"""Web UI / PWA serving: static assets, service worker, /healthz, /metrics.

Also checks that index.html, the JS bundles and the i18n table agree on
asset paths, DOM ids and translation keys, so a renamed element fails here
instead of silently breaking a sheet on the phone.
"""

from __future__ import annotations

import http.client
import json
import re
import threading
import unittest
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from us_proxy import __version__, web_app

WEB_UI = Path(web_app.WEB_UI_DIR)
STATIC = WEB_UI / "static"
JS_FILES = [WEB_UI / "app.js", STATIC / "sheets.js", STATIC / "theme.js", STATIC / "i18n.js", STATIC / "sw.js"]


class FakeGateway:
    """Just enough gateway for the routes under test."""

    public_url = ""
    tunnel_ws_port = 0

    def __init__(self, *, broken: bool = False) -> None:
        self.broken = broken

    def status(self, check_egress: bool = False) -> Dict[str, Any]:
        if self.broken:
            raise RuntimeError("status exploded")
        return {
            "running": True,
            "country": "US",
            "provider": "vpngate",
            "server": "203.0.113.7",
            "killswitch": True,
            "bytes_in": 1234,
            "bytes_out": 567,
            "ip": "203.0.113.7",
        }


class _Server:
    def __init__(self, token: str = "", gateway: Optional[FakeGateway] = None) -> None:
        self.srv = web_app.create_server(
            gateway or FakeGateway(), host="127.0.0.1", port=0, auth_token=token  # type: ignore[arg-type]
        )
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(
            target=self.srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )

    def __enter__(self) -> "_Server":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.srv.shutdown()
        self.srv.server_close()

    def get(self, path: str, headers: Optional[Dict[str, str]] = None) -> Tuple[int, Dict[str, str], bytes]:
        # http.client sends the path verbatim, so ".." segments reach the server.
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("GET", path, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
        finally:
            conn.close()


class _AssetCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.refs: List[str] = []
        self.ids: List[str] = []
        self.i18n_keys: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        a = dict(attrs)
        if a.get("id"):
            self.ids.append(a["id"] or "")
        for name in ("data-i18n", "data-i18n-placeholder", "data-i18n-title", "data-i18n-aria-label"):
            if a.get(name):
                self.i18n_keys.append(a[name] or "")
        for name in ("src", "href"):
            ref = a.get(name) or ""
            if tag in ("script", "link") and ref.startswith("/"):
                self.refs.append(ref)


def _parse_index() -> _AssetCollector:
    parser = _AssetCollector()
    parser.feed((WEB_UI / "index.html").read_text(encoding="utf-8"))
    return parser


def _english_keys() -> set:
    src = (STATIC / "i18n.js").read_text(encoding="utf-8")
    en_block = src[src.index("en: {"): src.index("es: {")]
    return set(re.findall(r'^\s*"([\w.]+)":', en_block, re.M))


class TestStaticAssets(unittest.TestCase):
    def test_index_and_root_assets(self):
        with _Server(token="secret") as s:
            for path, ctype in (
                ("/", "text/html"),
                ("/index.html", "text/html"),
                ("/style.css", "text/css"),
                ("/app.js", "application/javascript"),
                ("/manifest.json", "application/manifest+json"),
                ("/icon.svg", "image/svg+xml"),
            ):
                status, headers, body = s.get(path)
                self.assertEqual(status, 200, path)
                self.assertTrue(headers["content-type"].startswith(ctype), (path, headers["content-type"]))
                self.assertTrue(body, path)
            _, _, body = s.get("/manifest.json")
            manifest = json.loads(body)
            self.assertEqual(manifest["short_name"], "FreeVPN")
            self.assertEqual(manifest["scope"], "/")

    def test_static_files_served_with_js_type(self):
        with _Server() as s:
            for name in ("theme.js", "i18n.js", "sheets.js", "sw.js"):
                status, headers, body = s.get(f"/static/{name}")
                self.assertEqual(status, 200, name)
                self.assertTrue(headers["content-type"].startswith("application/javascript"), name)
                self.assertEqual(body, (STATIC / name).read_bytes())

    def test_service_worker_served_at_root_scope(self):
        with _Server(token="secret") as s:
            status, headers, body = s.get("/sw.js")
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "application/javascript; charset=utf-8")
        self.assertEqual(headers["service-worker-allowed"], "/")
        self.assertEqual(body, (STATIC / "sw.js").read_bytes())

    def test_static_path_traversal_rejected(self):
        with _Server() as s:
            for path in (
                "/static/../app.js",
                "/static/../../web_app.py",
                "/static/..%2F..%2Fweb_app.py",
                "/static/%2e%2e/index.html",
                "/static/",
                "/static/nope.js",
                "/static/../manifest.json",
            ):
                status, _, body = s.get(path)
                self.assertEqual(status, 404, path)
                self.assertNotIn(b"def do_GET", body)

    def test_unknown_static_extension_rejected(self):
        with _Server() as s:
            status, _, _ = s.get("/static/theme.py")
        self.assertEqual(status, 404)


class TestHealthAndMetrics(unittest.TestCase):
    def test_healthz_open_even_with_token(self):
        with _Server(token="secret") as s:
            status, headers, body = s.get("/healthz")
        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("application/json"))
        # No version for anonymous callers: /api/version has it behind the token.
        self.assertEqual(json.loads(body), {"ok": True, "service": "freevpn-gateway"})

    def test_api_version_requires_token(self):
        with _Server(token="secret") as s:
            status, _, _ = s.get("/api/version")
            self.assertEqual(status, 401)
            status, _, body = s.get("/api/version", {"Authorization": "Bearer secret"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["version"], __version__)

    def test_metrics_requires_token_when_configured(self):
        with _Server(token="secret") as s:
            status, _, _ = s.get("/metrics")
            self.assertEqual(status, 401)
            status, _, _ = s.get("/metrics", {"Authorization": "Bearer wrong"})
            self.assertEqual(status, 401)
            status, headers, body = s.get("/metrics", {"Authorization": "Bearer secret"})
            self.assertEqual(status, 200)
            status_q, _, _ = s.get("/metrics?token=secret")
            self.assertEqual(status_q, 401)  # the token never rides in a URL
        self.assertEqual(headers["content-type"], "text/plain; version=0.0.4; charset=utf-8")
        text = body.decode("utf-8")
        self.assertIn("# TYPE usproxy_gateway_up gauge", text)
        self.assertIn("usproxy_gateway_up 1", text)
        self.assertIn("usproxy_vpn_connected 1", text)
        self.assertIn("usproxy_metrics_scrapes_total", text)

    def test_metrics_open_without_token(self):
        with _Server() as s:
            status, _, body = s.get("/metrics")
        self.assertEqual(status, 200)
        self.assertIn(b"usproxy_gateway_up", body)

    def test_metrics_degrades_when_gateway_fails(self):
        with _Server(gateway=FakeGateway(broken=True)) as s:
            status, _, body = s.get("/metrics")
        self.assertEqual(status, 200)
        self.assertIn(b"usproxy_gateway_up 0", body)


class TestSecurityHeaders(unittest.TestCase):
    EXPECTED = {
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        # SAMEORIGIN / 'self', not DENY / 'none': install.html loads the Apple
        # mobileconfig in a same-origin iframe, and WebKit enforces these on the
        # framed response before it can become a profile download.
        "x-frame-options": "SAMEORIGIN",
        "permissions-policy": "camera=(), microphone=(), geolocation=()",
    }

    def test_every_response_path_carries_the_headers(self):
        with _Server(token="secret") as s:
            for path, want in (("/", 200), ("/app.js", 200), ("/static/sheets.js", 200), ("/sw.js", 200),
                               ("/healthz", 200), ("/api/status", 401), ("/nope", 404), ("/metrics", 401),
                               ("/install", 200)):
                status, headers, _ = s.get(path)
                self.assertEqual(status, want, path)
                for name, value in self.EXPECTED.items():
                    self.assertEqual(headers.get(name), value, (path, name))
                csp = headers.get("content-security-policy", "")
                self.assertIn("default-src 'self'", csp, path)
                self.assertIn("script-src 'self'", csp, path)
                self.assertIn("frame-ancestors 'self'", csp, path)
                self.assertNotIn("frame-ancestors 'none'", csp, path)
                self.assertIn("base-uri 'none'", csp, path)
                self.assertNotIn("unsafe-inline", csp, path)
                self.assertNotIn("unsafe-eval", csp, path)
                self.assertEqual(headers.get("server"), "freevpn-gateway", path)
                self.assertNotIn("Python", headers.get("server", ""), path)

    def test_csp_connect_src_matches_verify_js(self):
        with _Server() as s:
            _, headers, _ = s.get("/")
        csp = headers["content-security-policy"]
        connect = [d for d in csp.split(";") if d.strip().startswith("connect-src")][0]
        verify = (STATIC / "verify.js").read_text(encoding="utf-8")
        for host in re.findall(r'url: "(https://[^/?"]+)', verify):
            self.assertIn(host, connect, host)
        self.assertIn("frame-src 'self'", csp)  # install.html's hidden profile iframe

    def test_pwa_has_no_inline_script_or_style_for_csp(self):
        for page in ("index.html", "install.html"):
            html = (WEB_UI / page).read_text(encoding="utf-8")
            self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>", page)
            self.assertNotIn("<style", html, page)
            self.assertNotRegex(html, r'\sstyle="', page)
            self.assertNotRegex(html, r'\son[a-z]+="', page)
        for js in JS_FILES + [STATIC / "install.js", STATIC / "verify.js", STATIC / "places.js"]:
            src = js.read_text(encoding="utf-8")
            self.assertNotIn('style="', src, js.name)
            self.assertNotIn("eval(", src, js.name)


class TestIndexIntegrity(unittest.TestCase):
    def test_index_asset_references_resolve(self):
        refs = _parse_index().refs
        for needed in ("/style.css", "/app.js", "/static/theme.js", "/static/i18n.js", "/static/sheets.js", "/manifest.json"):
            self.assertTrue(any(r.split("?")[0] == needed for r in refs), needed)
        with _Server() as s:
            for ref in refs:
                status, _, _ = s.get(ref)
                self.assertEqual(status, 200, ref)

    def test_service_worker_shell_entries_exist(self):
        src = (STATIC / "sw.js").read_text(encoding="utf-8")
        shell = re.search(r"const SHELL = \[(.*?)\];", src, re.S)
        self.assertIsNotNone(shell)
        paths = re.findall(r'"(/[^"]*)"', shell.group(1))
        self.assertIn("/static/sheets.js", paths)
        with _Server() as s:
            for path in paths:
                status, _, _ = s.get(path)
                self.assertEqual(status, 200, path)

    def test_ids_unique(self):
        ids = _parse_index().ids
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        self.assertEqual(dupes, [])

    def test_js_dom_ids_exist_in_index(self):
        ids = set(_parse_index().ids)
        for js in (WEB_UI / "app.js", STATIC / "sheets.js"):
            used = set(re.findall(r'\$\("([A-Za-z][\w-]*)"\)', js.read_text(encoding="utf-8")))
            self.assertTrue(used, js.name)
            missing = sorted(used - ids)
            self.assertEqual(missing, [], f"{js.name} references ids missing from index.html")

    def test_every_sheet_is_wired(self):
        sheets_js = (STATIC / "sheets.js").read_text(encoding="utf-8")
        for sheet in ("devicesSheet", "historySheet", "diagSheet", "settingsSheet", "helpSheet"):
            self.assertIn(f'"{sheet}"', sheets_js, sheet)
        for endpoint in (
            "/api/devices", "/api/usage?days=30", "/api/history?limit=50", "/api/history/clear",
            "/api/diagnostics", "/api/leaktest", "/api/schedule", "/api/version", "/sw.js",
        ):
            self.assertIn(endpoint, sheets_js, endpoint)

    def test_i18n_keys_defined(self):
        keys = _english_keys()
        self.assertIn("status.protected", keys)
        missing = sorted(set(_parse_index().i18n_keys) - keys)
        self.assertEqual(missing, [], "index.html data-i18n keys missing from i18n.js (en)")
        install_html = (WEB_UI / "install.html").read_text(encoding="utf-8")
        install_keys = set(re.findall(r'data-i18n="([\w.]*\w)"', install_html))
        self.assertEqual(sorted(install_keys - keys), [], "install.html data-i18n keys missing from i18n.js (en)")
        for js_path in (WEB_UI / "app.js", STATIC / "sheets.js", STATIC / "install.js", STATIC / "verify.js"):
            src = js_path.read_text(encoding="utf-8")
            used = set(re.findall(r'\bt\("([\w.]*\w)"\s*[,)]', src))
            if js_path.name == "install.js":
                used |= set(re.findall(r'"(install\.[\w.]+)"', src))
            elif js_path.name == "verify.js":
                used |= set(re.findall(r'"(verify\.\w+)"', src))
            elif js_path.name == "app.js":
                used |= set(re.findall(r'"(relay\.[\w.]+)"', src))
            self.assertEqual(sorted(used - keys), [], f"{js_path.name} keys missing from i18n.js (en)")

    def test_scripts_load_in_dependency_order(self):
        refs = [r.split("?")[0] for r in _parse_index().refs if r.endswith(".js") or ".js?" in r]
        order = ["/static/theme.js", "/static/i18n.js", "/app.js", "/static/sheets.js"]
        self.assertEqual([r for r in refs if r in order], order)

    def test_css_braces_balanced(self):
        css = (WEB_UI / "style.css").read_text(encoding="utf-8")
        self.assertIn('[data-theme="light"]', css)
        self.assertEqual(css.count("{"), css.count("}"), "unbalanced braces in style.css")

    def test_token_dialog_explains_pairing_in_every_language(self):
        html = (WEB_UI / "index.html").read_text(encoding="utf-8")
        dialog = html[html.index('id="tokenModal"'):html.index("</form>", html.index('id="tokenModal"'))]
        self.assertIn('data-i18n="token.hint"', dialog)
        self.assertIn('data-i18n="token.noToken"', dialog)
        src = (STATIC / "i18n.js").read_text(encoding="utf-8")
        locales = re.findall(r"^    (\w+): \{$", src, re.M)
        self.assertEqual(locales[0], "en")
        self.assertGreaterEqual(len(locales), 4)
        for i, code in enumerate(locales):
            end = src.index(f"    {locales[i + 1]}: {{") if i + 1 < len(locales) else src.index("const HTML_LANG")
            block = src[src.index(f"    {code}: {{"):end]
            for key in ("token.hint", "token.noToken"):
                with self.subTest(lang=code, key=key):
                    self.assertIn(f'"{key}":', block)

    def test_downloads_never_put_the_token_in_a_url(self):
        app_js = (WEB_UI / "app.js").read_text(encoding="utf-8")
        sheets_js = (STATIC / "sheets.js").read_text(encoding="utf-8")
        for name, js in (("app.js", app_js), ("sheets.js", sheets_js)):
            with self.subTest(js=name):
                self.assertNotIn("withToken", js)
                self.assertNotRegex(js, r'["\'`&?]token=')
        self.assertIn('headers.Authorization = "Bearer " + state.token', app_js)
        self.assertIn("URL.createObjectURL(await res.blob())", app_js)
        self.assertIn('bindDownload($("downloadConfBtn"), "/api/wireguard/config?download=1"', app_js)
        self.assertIn('bindDownload($("downloadOvpnBtn"), dl,', app_js)
        self.assertIn('A.bindDownload(dl, "/api/devices/config?download=1&id="', sheets_js)

    def test_download_buttons_cannot_navigate_to_the_api_before_binding(self):
        html = (WEB_UI / "index.html").read_text(encoding="utf-8")
        self.assertNotIn('href="/api/', html)
        for btn in ("downloadConfBtn", "downloadOvpnBtn"):
            with self.subTest(btn=btn):
                self.assertRegex(html, rf'id="{btn}" href="#"')

    def test_wireguard_download_error_keeps_the_qr(self):
        app_js = (WEB_UI / "app.js").read_text(encoding="utf-8")
        start = app_js.index("async function loadWireGuardConfig")
        body = app_js[start:app_js.index("\n  }\n", start)]
        bind = body[body.index('bindDownload($("downloadConfBtn")'):body.index("const presets")]
        self.assertNotIn("qrBox", bind)
        self.assertIn("dlError.textContent = msg", bind)
        self.assertIn('const dlError = $("wgDownloadError");', body)
        html = (WEB_UI / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="wgDownloadError" role="alert" hidden', html)

    def test_service_worker_cache_matches_asset_version(self):
        sw = (STATIC / "sw.js").read_text(encoding="utf-8")
        cache = re.search(r'const CACHE = "freevpn-shell-v([\d.]+)";', sw)
        self.assertIsNotNone(cache)
        for page in ("index.html", "install.html"):
            versions = set(re.findall(r"\?v=([\d.]+)", (WEB_UI / page).read_text(encoding="utf-8")))
            with self.subTest(page=page):
                self.assertEqual(versions, {cache.group(1)})



class TestForcedSetupUpdate(unittest.TestCase):
    """Existing browsers are sent through Phone Setup again for the v2 relay profile."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.html = (WEB_UI / "index.html").read_text(encoding="utf-8")
        cls.app = (WEB_UI / "app.js").read_text(encoding="utf-8")
        cls.install = (STATIC / "install.js").read_text(encoding="utf-8")
        cls.css = (WEB_UI / "style.css").read_text(encoding="utf-8")
        start = cls.html.index('id="setupModal"')
        cls.setup = cls.html[start:cls.html.index("<!-- Devices -->", start)]

    def _fn(self, name: str) -> str:
        start = self.app.index(f"function {name}(")
        return self.app[start:self.app.index("\n  }\n", start)]

    def test_banner_and_footer_markup(self):
        body = self.setup[self.setup.index('class="modal-body"'):]
        banner = body.index('id="setupUpdateBanner"')
        self.assertLess(banner, body.index('id="phoneProgress"'), "banner sits at the top of the sheet")
        self.assertGreater(body.index('id="setupUpdateFooter"'), body.index('id="otherMethods"'))
        self.assertRegex(self.setup, r'<div class="setup-update-banner" id="setupUpdateBanner" role="alert"[^>]* hidden>')
        self.assertRegex(self.setup, r'<div class="setup-update-footer" id="setupUpdateFooter" hidden>')
        self.assertRegex(
            self.setup,
            r'<button class="secondary-btn" id="setupUpdateConfirmBtn" type="button" '
            r'data-i18n="setup.updateConfirm">',
        )
        for key in ("setup.updateTitle", "setup.updateBody", "setup.updateConfirm"):
            self.assertIn(f'data-i18n="{key}"', self.setup)
        # Existing ids stay where they were.
        for elem_id in ("closeSetupBtn", "phoneDoneBtn", "installRelayBtn", "openHiddifyBtn", "copyVlessBtn"):
            self.assertEqual(self.html.count(f'id="{elem_id}"'), 1, elem_id)

    def test_english_strings(self):
        src = (STATIC / "i18n.js").read_text(encoding="utf-8")
        en = src[src.index("en: {"):src.index("es: {")]
        self.assertIn('"setup.updateTitle": "Setup update required"', en)
        self.assertIn(
            '"setup.updateBody": "FreeVPN updated how disconnect and local network bypass work. Reinstall '
            'your FreeVPN profile below (replaces your old one in place), or switch to Hiddify for 1-tap off."',
            en,
        )
        self.assertIn('"setup.updateConfirm": "I\'ve finished updating my setup"', en)
        self.assertIn(
            '"notice.relayOutdated": "This device is still using an older FreeVPN profile. '
            'Tap Phone Setup to reinstall the updated profile."',
            en,
        )

    def test_every_existing_browser_is_forced(self):
        # Nothing stored means "0": every browser set up before this release
        # is below setup_version 2 and goes through Phone Setup again.
        self.assertIn('const SETUP_VERSION_KEY = "freevpn_setup_version";', self.app)
        self.assertIn("const FORCED_SETUP_MIN = 2;", self.app)
        needs = self._fn("needsSetupUpdate")
        self.assertIn("Number(st && st.setup_version) || 0", needs)
        self.assertIn("if (req < FORCED_SETUP_MIN) return false;", needs)  # older gateways
        self.assertIn('(Number(readStore(SETUP_VERSION_KEY, "0")) || 0) < req', needs)

    def test_forced_setup_opens_locked_after_status(self):
        force = self._fn("maybeForceSetup")
        self.assertIn("needsSetupUpdate(st)", force)
        self.assertIn('if (!$("tokenModal").hidden) return;', force)
        self.assertIn("state.setupForced = true;", force)
        self.assertIn("relayDownloadVersion() >= requiredSetupVersion(st)", force)
        self.assertLess(force.index("relayDownloadVersion()"), force.index("state.setupForced = true;"))
        setup = self._fn("openSetup")
        self.assertIn('{ focus: "setupUpdateBanner", locked: true }', setup)
        self.assertIn("renderSetupGate();", setup)
        # Checked after every /api/status render.
        for fn in ("loadAllOnce", "pollStatus"):
            body = self.app[self.app.index(f"async function {fn}("):]
            body = body[:body.index("\n  }\n")]
            self.assertLess(body.index("renderStatus();"), body.index("maybeForceSetup();"), fn)

    def test_gate_hides_close_and_shows_banner(self):
        gate = self._fn("renderSetupGate")
        self.assertIn('$("closeSetupBtn").hidden = forced;', gate)
        self.assertIn('$("setupUpdateBanner").hidden = !forced;', gate)
        self.assertIn('$("setupUpdateFooter").hidden = !forced;', gate)
        self.assertIn('classList.toggle("primary-btn", promoted)', gate)
        release = self._fn("releaseSetupGate")
        self.assertIn("state.setupForced = false;", release)
        self.assertIn("setSetupLocked(false);", release)
        self.assertIn("entry.locked = locked;", self._fn("setSetupLocked"))
        done = self._fn("completeSetupUpdate")
        self.assertIn("writeStore(SETUP_VERSION_KEY, String(req));", done)
        self.assertIn("releaseSetupGate({ close });", done)

    def test_setup_actions_complete_the_update(self):
        app = self.app
        self.assertIn('$("setupUpdateConfirmBtn").onclick = () => completeSetupUpdate({ close: true });', app)
        self.assertIn('$("phoneDoneBtn").onclick = () => completeSetupUpdate({ close: true });', app)
        self.assertIn('["downloadConfBtn", "downloadOvpnBtn"].forEach', app)
        copy = app[app.index('$("copyVlessBtn").onclick'):]
        self.assertIn("completeSetupUpdate();", copy[:copy.index("};")])
        deep = app[app.index('["openHiddifyBtn", "openStreisandBtn", "openSingboxBtn"].forEach'):]
        self.assertIn("completeSetupUpdate();", deep[:deep.index("});\n  });")])
        relay = app[app.index('["installRelayBtn", "macRelayBtn"].forEach'):]
        self.assertIn("markSetupAction();", relay[:relay.index("});\n  });")])

    def test_install_link_carries_the_setup_version(self):
        href = self._fn("relayInstallHref")
        self.assertIn('(ver ? "&v=" + ver : "")', href)
        self.assertIn("requiredSetupVersion(state.relay) || requiredSetupVersion(state.status)", href)
        self.assertIn('const RELAY_DL_VER_KEY = "freevpn_relay_dl_ver";', self.app)
        self.assertIn("/^\\d{1,5}$/.test(raw)", self._fn("relayDownloadVersion"))

    def test_install_page_records_the_version(self):
        js = self.install
        self.assertIn('const VERSION_KEY = "freevpn_relay_dl_ver";', js)
        self.assertIn("const VERSION = /^[1-9]\\d{0,4}$/;", js)
        # Read before takeProfile() rewrites the address bar.
        self.assertLess(js.index("const setupVersion = takeVersion();"), js.index("const profile = takeProfile();"))
        remember = js[js.index("function remember(at)"):js.index("function renderExpiry()")]
        self.assertIn("if (setupVersion) localStorage.setItem(VERSION_KEY, setupVersion);", remember)
        # Only after the profile answered: a failed download completes nothing.
        body = js[js.index("async function download()"):js.index("function applyPlatform()")]
        self.assertLess(body.index('setStatus("install.failed", "warn")'), body.index("remember(startedAt)"))
        take = js[js.index("function takeVersion()"):js.index("function setStatus(")]
        self.assertIn("VERSION.test(fromUrl)", take)
        self.assertIn("VERSION.test(saved)", take)

    def test_outdated_profile_notice(self):
        status = self.app[self.app.index("function renderStatus()"):]
        self.assertIn(
            'const relayOutdated = !state.setupForced && Boolean(st.relay_profile_outdated) &&\n'
            '      (state.platform === "ios" || state.platform === "macos");',
            status,
        )
        order = [status.index(f"}} else if ({name}) {{") for name in ("checkFailed", "relayOutdated", "gatewayDirect")]
        self.assertEqual(order, sorted(order))
        self.assertLess(status.index("if (deviceBypassed) {"), order[0])
        branch = status[order[1]:order[2]]
        self.assertIn('t("notice.relayOutdated")', branch)
        self.assertIn('$("noticeSetupBtn").hidden = false;', branch)

    def test_styles_use_the_alert_palette_without_inline_css(self):
        for sel in (".setup-update-banner {", ".setup-update-footer {", ".setup-update-title {"):
            self.assertIn(sel, self.css)
        banner = self.css[self.css.index(".setup-update-banner {"):]
        banner = banner[:banner.index("}")]
        self.assertIn("var(--amber-rgb)", banner)
        self.assertIn("var(--tint-amber)", banner)
        footer = self.css[self.css.index(".setup-update-footer {"):]
        self.assertIn("position: sticky;", footer[:footer.index("}")])
        self.assertNotRegex(self.setup, r'\sstyle="')
        self.assertNotRegex(self.setup, r'\son[a-z]+="')



class TestMobileWebFixes(unittest.TestCase):
    """Phone web app regressions found driving the UI at 390x844 and 360x800."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = (WEB_UI / "app.js").read_text(encoding="utf-8")
        cls.sheets = (STATIC / "sheets.js").read_text(encoding="utf-8")
        cls.css = (WEB_UI / "style.css").read_text(encoding="utf-8")
        cls.i18n = (STATIC / "i18n.js").read_text(encoding="utf-8")

    def _fn(self, name: str, src: Optional[str] = None) -> str:
        src = self.app if src is None else src
        start = src.index(f"function {name}(")
        return src[start:src.index("\n  }\n", start)]

    def test_tiles_wait_for_the_token(self):
        # /setup?pair=CODE: a tokenless /api/devices at load answered 401 and
        # locked the token dialog over Phone Setup while the pairing claim ran.
        tail = self.sheets[self.sheets.index("I18N.apply(document);"):]
        self.assertNotRegex(tail, r"^\s*primeTiles\(\);\s*loadVersion\(\);", "no tile fetch at load")
        self.assertIn('document.addEventListener("freevpn:loaded", () => {\n    primeTiles();\n    loadVersion();', tail)
        once = self._fn("loadAllOnce")
        self.assertIn('if (!st.error && (!retry || firstAnswer)) document.dispatchEvent(new CustomEvent("freevpn:loaded"));',
                      once)
        # A request sent before the token arrived is retried once with it.
        fetcher = self._fn("authedFetch")
        self.assertIn("const sent = state.token;", fetcher)
        self.assertIn("res.status === 401 && state.token && state.token !== sent", fetcher)
        for fn in ("api", "apiOptional"):
            self.assertIn("await authedFetch(path, options)", self._fn(fn), fn)

    def test_back_button_closes_the_top_sheet(self):
        self.assertIn('history.pushState({ freevpnSheet: id }, "");', self._fn("pushSheetEntry"))
        self.assertIn("history.back();", self._fn("popSheetEntry"))
        pop = self.app[self.app.index('window.addEventListener("popstate", () => {'):]
        pop = pop[:pop.index("\n  });\n")]
        self.assertIn("if (top.locked) pushSheetEntry(top.id);", pop)
        self.assertIn("else closeSheet(top.id, { fromHistory: true });", pop)
        self.assertIn("if (!wasOpen) pushSheetEntry(id);", self._fn("openSheet"))
        self.assertIn("if (wasOpen && !fromHistory) popSheetEntry();", self._fn("closeSheet"))
        # Back from /install reloads onto Phone Setup's own entry.
        boot = self.app[self.app.index("(async function boot() {"):]
        self.assertIn('restored === "setupModal"', boot)
        self.assertIn('sheetHistory.adopt = "setupModal";', boot)
        self.assertLess(boot.index("sheetHistory.adopt"), boot.index("cleanLaunchUrl(launch)"))

    def test_reload_with_a_sheet_open_does_not_eat_a_back_press(self):
        # A reload kept another sheet's entry with no sheet behind it: the
        # first Back popped onto the same page and did nothing.
        boot = self.app[self.app.index("(async function boot() {"):]
        restored = boot[boot.index("} else if (restored) {"):]
        restored = restored[:restored.index("\n    }\n")]
        self.assertIn("history.back();", restored)
        self.assertNotIn("replaceState", restored)
        pop = self.app[self.app.index('window.addEventListener("popstate", () => {'):]
        pop = pop[:pop.index("\n  });\n")]
        stale = pop[pop.index("if (sheetHistory.depth <= 0) {"):pop.index("sheetHistory.depth -= 1;")]
        self.assertIn("if (history.state && history.state.freevpnSheet) {", stale)
        self.assertIn("history.back();", stale)

    def test_sheets_trap_focus(self):
        layers = self._fn("syncSheetLayers")
        self.assertIn('app.toggleAttribute("inert", open.length > 0);', layers)
        for fn in ("openSheet", "closeSheet"):
            self.assertIn("syncSheetLayers();", self._fn(fn), fn)
        trap = self.app[self.app.index('if (e.key !== "Tab" || e.defaultPrevented) return;'):]
        trap = trap[:trap.index("\n  });\n")]
        self.assertIn('from.closest("details:not([open])")', trap)
        self.assertIn("(e.shiftKey ? last : first).focus();", trap)
        top = self._fn("topSheet")
        self.assertLess(top.index('$("tokenModal").hidden'), top.index("sheetStack.length - 1"))

    def test_banners_are_announced_while_a_sheet_makes_them_inert(self):
        # Both banners live inside the inert .app: an error raised from a
        # sheet (or the gateway going away under one) went unannounced.
        html = (WEB_UI / "index.html").read_text(encoding="utf-8")
        app_at = html.index('<div class="app">')
        for el in ('id="errorBanner"', 'id="offlineBanner"'):
            self.assertGreater(html.index(el), app_at, el)
        self.assertLess(html.index('id="liveRegion"'), app_at)
        err = self._fn("showError")
        self.assertIn("if (changed && topSheet()) announce(clean);", err)
        net = self._fn("renderNetBanner")
        self.assertIn('const appeared = (offline || down) && $("offlineBanner").hidden;', net)
        self.assertIn("if (appeared && topSheet()) announce(text);", net)

    def test_unreachable_gateway_is_shown(self):
        self.assertIn("const GATEWAY_DOWN_AFTER = 2;", self.app)
        banner = self._fn("renderNetBanner")
        self.assertIn('t(offline ? "net.offline" : "net.unreachable")', banner)
        self.assertIn('if (ok && state.errorSource === "network") showError("");', self._fn("noteGateway"))
        status = self.app[self.app.index("function renderStatus()"):]
        self.assertIn('} else if ((running && state.errorSource === "status") || settledAsAsked) {\n      showError("");',
                      status)
        self.assertIn('showError(t("net.unreachable"), "network")', self._fn("runTransition"))
        poll = self._fn("pollStatus")
        self.assertIn("noteGateway(true);", poll)
        self.assertIn("if (!(err instanceof UnauthorizedError)) noteGateway(false);", poll)
        # Route switches drop a poll or two mid-connect: no banner for those.
        wait = self._fn("waitForTransition")
        self.assertIn("if (failures > TRANSITION_DROPS_OK) noteGateway(false);", wait)
        self.assertEqual(wait.count("noteGateway(false)"), 1)
        self.assertIn("const TRANSITION_DROPS_OK = 3;", self.app)
        # sheets.js routes online/offline through app.js instead of its own text.
        self.assertIn("A.setBrowserOffline(offline)", self.sheets)

    def test_slow_banner_goes_once_the_action_ends_as_asked(self):
        # "Taking longer than expected" stayed over a connect that came up on
        # a later poll: it was an "action" error, which nothing clears.
        run = self._fn("runTransition")
        self.assertIn("state.transitionExpect = expectRunning;", run)
        self.assertIn('showError(t("err.slow"), "transition");', run)
        self.assertNotIn('else if (!settled) showError(t("err.slow"));', run)
        status = self.app[self.app.index("function renderStatus()"):]
        self.assertIn('const settledAsAsked = state.errorSource === "transition" && !state.action &&\n'
                      '      !st.connecting && !st.disconnecting && running === state.transitionExpect;', status)

    def test_first_load_keeps_what_arrived(self):
        once = self._fn("loadAllOnce")
        self.assertIn("const settle = (p) => p.then((value) => ({ value }), (error) => ({ error }));", once)
        self.assertNotRegex(once, r"Promise\.all\(\[\s*api\(")
        self.assertIn("if (countries.value) {\n        renderCountries();", once)
        poll = self._fn("pollStatus")
        self.assertIn("if (!state.action && (!state.loaded || !state.catalogLoaded)) {", poll)
        self.assertIn("return loadAll({ retry: true });", poll)
        self.assertIn("loadAllInflight = loadAllOnce(retry === true)", self._fn("loadAll"))

    def test_incomplete_catalog_retry_is_cheap_and_backs_off(self):
        # Each idle poll re-ran the whole first load while /api/providers kept
        # failing: status, providers, countries, a country-list rebuild, a
        # /api/probe POST and freevpn:loaded (devices, usage, version) again.
        once = self._fn("loadAllOnce")
        self.assertIn("const catalogDue = !retry || Date.now() >= state.catalogRetryAt;", once)
        self.assertIn("(catalogDue && !(retry && loaded) ? settle(api(path)) : Promise.resolve({ skipped: true }));",
                      once)
        self.assertIn('part(state.providersLoaded, "/api/providers"),', once)
        self.assertIn('part(state.countriesLoaded, "/api/countries"),', once)
        self.assertIn("CATALOG_RETRY_MS[Math.min(state.catalogFailures, CATALOG_RETRY_MS.length) - 1];", once)
        self.assertIn("state.catalogLoaded = state.providersLoaded && state.countriesLoaded;", once)
        # Re-render and re-probe only for a part that just arrived.
        self.assertIn("if (countries.value) {\n        renderCountries();", once)
        self.assertIn("const CATALOG_RETRY_MS = [5000, 10000, 20000, 40000, 60000];", self.app)
        # Refresh is wired straight to loadAll: a click event must not turn it into a retry.
        self.assertIn('$("refreshBtn").onclick = loadAll;', self.app)

    def test_a_render_error_never_stops_the_status_poll(self):
        once = self._fn("loadAllOnce")
        body = once[once.index("    try {\n"):]
        self.assertIn("} catch (err) {", body)
        self.assertTrue(body.rstrip().endswith("schedulePoll(POLL_IDLE_MS);"), body[-200:])
        self.assertLess(body.index("} catch (err) {"), body.rindex("schedulePoll(POLL_IDLE_MS);"))

    def test_android_never_gets_ios_settings_advice(self):
        status = self.app[self.app.index("function renderStatus()"):]
        self.assertIn('const viaRelay = Boolean(st.relay_enabled) && state.platform !== "android";', status)

    def test_relay_iphone_is_not_told_to_use_hiddify(self):
        status = self.app[self.app.index("function renderStatus()"):]
        self.assertIn('relayPrimary() ? "notice.bypassedPhoneRelay" : "notice.bypassedPhone"', status)
        self.assertIn('t(relayPrimary() ? "setup.notRoutedRelay" : "setup.notRouted")', self.app)
        en = self.i18n[self.i18n.index("en: {"):self.i18n.index("es: {")]
        for key in ("notice.bypassedPhoneRelay", "setup.notRoutedRelay"):
            line = en[en.index(f'"{key}"'):].split("\n", 1)[0]
            self.assertNotIn("Hiddify", line, key)
            self.assertIn("VPN & Device Management", line, key)

    def test_provider_filter_only_where_it_has_servers(self):
        connect = self._fn("connectCountry")
        self.assertIn("(row.providers || []).includes(state.selectedProvider)", connect)
        self.assertIn('const chosen = provider || (filterFits ? state.selectedProvider : "auto");', connect)

    def test_sticky_bars_and_tap_targets(self):
        css = self.css
        self.assertNotIn("html, body { overflow-x: hidden; }", css)
        self.assertNotIn("body.sheet-open { overflow: hidden; }", css)
        self.assertIn("html { overflow-x: hidden; }", css)
        self.assertIn("body { overflow-x: clip; }", css)
        self.assertIn("html:has(> body.sheet-open) { overflow: hidden; }", css)
        coarse = css[css.index("@media (pointer: coarse) {"):]
        coarse = coarse[:coarse.index("\n}\n")]
        self.assertIn(".expand-btn { width: 40px; height: 44px; }", coarse)
        self.assertIn(".close-x::after { inset: -7px; }", coarse)

    def test_new_strings_in_every_language(self):
        blocks = re.split(r"^    (en|es|km|zh): \{", self.i18n, flags=re.M)
        langs = dict(zip(blocks[1::2], blocks[2::2]))
        self.assertEqual(set(langs), {"en", "es", "km", "zh"})
        for lang, block in langs.items():
            for key in ("net.unreachable", "tools.devicesSubOne"):
                self.assertRegex(block, rf'"{re.escape(key)}": "[^"]+"', f"{lang} {key}")
            self.assertIn("{online}", block[block.index('"tools.devicesSubOne"'):].split("\n", 1)[0], lang)
        self.assertIn('"tools.devicesSubOne" : "tools.devicesSub"', self.sheets)


if __name__ == "__main__":
    unittest.main()
