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
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)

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

    def test_content_types_cover_web_formats(self):
        for ext in (".js", ".css", ".html", ".json", ".svg", ".png", ".ico", ".webmanifest"):
            self.assertIn(ext, web_app._CONTENT_TYPES)


class TestHealthAndMetrics(unittest.TestCase):
    def test_healthz_open_even_with_token(self):
        with _Server(token="secret") as s:
            status, headers, body = s.get("/healthz")
        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("application/json"))
        self.assertEqual(
            json.loads(body), {"ok": True, "service": "freevpn-gateway", "version": __version__}
        )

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
            self.assertEqual(status_q, 200)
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
        used = set(re.findall(r'\bt\("([\w.]*\w)"\s*[,)]', (STATIC / "sheets.js").read_text(encoding="utf-8")))
        self.assertEqual(sorted(used - keys), [], "sheets.js t() keys missing from i18n.js (en)")

    def test_scripts_load_in_dependency_order(self):
        refs = [r.split("?")[0] for r in _parse_index().refs if r.endswith(".js") or ".js?" in r]
        order = ["/static/theme.js", "/static/i18n.js", "/app.js", "/static/sheets.js"]
        self.assertEqual([r for r in refs if r in order], order)

    def test_css_has_light_theme_and_new_components(self):
        css = (WEB_UI / "style.css").read_text(encoding="utf-8")
        self.assertIn('[data-theme="light"]', css)
        self.assertIn("#f4f6fa", css)
        for cls in (
            ".offline-banner", ".inline-form", ".new-device", ".item-list", ".error-inline",
            ".stat-grid", ".usage-chart", ".section-head", ".confirm-row", ".leak-result",
            ".badge.pass", ".badge.warn", ".badge.fail", ".segmented", ".field-row",
            ".field-grid", ".select-input", ".check-row", ".shortcut-list", "kbd",
            ".settings-footer", ".tool-tile", ".sr-only",
        ):
            self.assertIn(cls, css, cls)
        self.assertEqual(css.count("{"), css.count("}"), "unbalanced braces in style.css")

    def test_js_files_present(self):
        for js in JS_FILES:
            self.assertTrue(js.is_file(), js)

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


if __name__ == "__main__":
    unittest.main()
