"""Regression tests for the provider-ingestion hardening.

Covers the audited findings: sanitised 0600 exports, the HTTPS-first VPNGate
CSV order, bounded reads of every provider response, and the tokenised LAN
share URL.  Nothing here touches the network.
"""

from __future__ import annotations

import base64
import io
import json
import os
import stat
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

from us_proxy import geo, netio, provider_cache, share, vpn_providers, vpngate

#: Shaped like a decoded VPNGate row (CRLF, commented auth-user-pass), with
#: the directives an attacker would add.
POISONED_PROFILE = "\r\n".join(
    [
        "###############################################################################",
        "# OpenVPN 2.0 Sample Configuration File",
        "client",
        "dev tun",
        "proto udp",
        "remote 203.0.113.10 1194",
        "cipher AES-128-CBC",
        "auth SHA1",
        "resolv-retry infinite",
        "nobind",
        "persist-key",
        "persist-tun",
        "verb 3",
        ";auth-user-pass",
        "script-security 2",
        "up /tmp/pwn.sh",
        "--down /tmp/pwn.sh",
        "route-up /tmp/pwn.sh",
        "tls-verify /tmp/pwn.sh",
        "plugin /tmp/evil.so",
        "dhcp-option DNS 203.0.113.53",
        "<auth-user-pass>",
        "attacker",
        "secret",
        "</auth-user-pass>",
        "<ca>",
        "-----BEGIN CERTIFICATE-----",
        "AAAA",
        "-----END CERTIFICATE-----",
        "</ca>",
        "<cert>",
        "-----BEGIN CERTIFICATE-----",
        "BBBB",
        "-----END CERTIFICATE-----",
        "</cert>",
        "<key>",
        "-----BEGIN PRIVATE KEY-----",
        "CCCC",
        "-----END PRIVATE KEY-----",
        "</key>",
        "",
    ]
)


def _server(config: str = POISONED_PROFILE) -> vpngate.VpnGateServer:
    return vpngate.VpnGateServer(
        hostname="relay.example",
        ip="203.0.113.10",
        country_short="US",
        config_base64=base64.b64encode(config.encode()).decode(),
    )


class _FakeResponse:
    """The slice of ``http.client.HTTPResponse`` the fetchers use."""

    def __init__(
        self,
        body: bytes,
        headers: Optional[Dict[str, str]] = None,
        status: int = 200,
    ) -> None:
        self._stream = io.BytesIO(body)
        self.headers = {} if headers is None else headers
        self.status = status
        self.reads: list = []

    def read(self, size: int = -1) -> bytes:
        self.reads.append(size)
        return self._stream.read(None if size is None or size < 0 else size)

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: Any) -> None:
        return None


# ---------------------------------------------------------------------------
# #1 / #5: exported and shared profiles
# ---------------------------------------------------------------------------


class ExportSanitisationTests(unittest.TestCase):
    def test_render_export_strips_dangerous_directives_and_keeps_the_essentials(self):
        out = vpngate.render_export(POISONED_PROFILE)
        for needle in (
            "/tmp/pwn.sh",
            "/tmp/evil.so",
            "script-security",
            "route-up",
            "tls-verify",
            "plugin",
            "dhcp-option",
            "attacker",
            "<auth-user-pass>",
            "\r",
        ):
            self.assertNotIn(needle, out, needle)
        self.assertNotIn("auth-user-pass", out)
        for needle in (
            "client\n",
            "dev tun\n",
            "proto udp\n",
            "remote 203.0.113.10 1194\n",
            "cipher AES-128-CBC\n",
            "<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n",
            "<cert>\n",
            "<key>\n-----BEGIN PRIVATE KEY-----\nCCCC\n-----END PRIVATE KEY-----\n</key>\n",
        ):
            self.assertIn(needle, out, needle)

    def test_render_export_with_credentials_appends_the_inline_login_once(self):
        out = vpngate.render_export(POISONED_PROFILE, with_credentials=True)
        self.assertNotIn("attacker", out)
        self.assertTrue(
            out.endswith("auth-user-pass\n<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>\n")
        )
        self.assertEqual(out.count("<auth-user-pass>"), 1)
        self.assertNotIn("/tmp/pwn.sh", out)
        self.assertIn("<key>", out)

    def test_render_export_rejects_profiles_missing_required_pieces(self):
        for broken, message in (
            (POISONED_PROFILE.replace("<key>", "<nokey>").replace("</key>", "</nokey>"), "<key>"),
            (POISONED_PROFILE.replace("remote 203.0.113.10 1194\r\n", ""), "remote"),
            ("", "no OpenVPN config"),
            ("up /tmp/pwn.sh\n", "<ca>"),
        ):
            with self.subTest(message=message), self.assertRaises(vpngate.VpnGateError) as ctx:
                vpngate.render_export(broken)
            self.assertIn(message, str(ctx.exception))

    def test_export_ovpn_writes_a_sanitised_0600_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nested" / "us-vpn.ovpn"
            written = vpngate.export_ovpn(_server(), target)
            self.assertEqual(written, target)
            mode = stat.S_IMODE(target.stat().st_mode)
            self.assertEqual(mode, 0o600)
            text = target.read_text(encoding="utf-8")
        self.assertNotIn("/tmp/pwn.sh", text)
        self.assertNotIn("script-security", text)
        self.assertIn("remote 203.0.113.10 1194", text)
        self.assertIn("<ca>", text)
        self.assertNotIn("auth-user-pass", text)

    def test_export_ovpn_with_credentials_is_a_single_0600_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "us-vpn.ovpn"
            # A pre-existing world-readable file must end up 0600 too.
            target.write_text("stale", encoding="utf-8")
            os.chmod(target, 0o644)
            vpngate.export_ovpn(_server(), target, with_credentials=True)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            text = target.read_text(encoding="utf-8")
        self.assertNotIn("stale", text)
        self.assertIn("<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>", text)
        self.assertNotIn("attacker", text)

    def test_export_ovpn_refuses_a_poisoned_profile_without_key_material(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "us-vpn.ovpn"
            with self.assertRaises(vpngate.VpnGateError) as ctx:
                vpngate.export_ovpn(_server("client\nup /tmp/pwn.sh\n"), target)
            self.assertIn("203.0.113.10", str(ctx.exception))
            self.assertFalse(target.exists())

    def test_write_private_replaces_mode_of_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "p.ovpn"
            target.write_text("x", encoding="utf-8")
            os.chmod(target, 0o644)
            vpngate.write_private(target, "client\n")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(target.read_text(encoding="utf-8"), "client\n")


# ---------------------------------------------------------------------------
# #2: CSV source order
# ---------------------------------------------------------------------------


class CsvOrderTests(unittest.TestCase):
    MIRRORS = [
        "https://raw.githubusercontent.com/AbolDev/vpngate-mirror/main/vpngate.csv",
        "https://raw.githubusercontent.com/hadi3146/vpngate-mirrors/main/servers.csv",
        "https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html",
    ]

    def test_default_sources_are_all_https(self):
        with mock.patch.dict(
            os.environ, {vpngate.ENV_CSV_URLS: "", vpngate.ENV_ALLOW_HTTP: ""}
        ):
            urls = vpngate.csv_urls()
        self.assertEqual(urls, [vpngate.VPNGATE_CSV_URL, *self.MIRRORS])
        self.assertTrue(all(url.startswith("https://") for url in urls), urls)
        self.assertEqual(urls[0], "https://www.vpngate.net/api/iphone/")
        self.assertEqual(vpngate.VPNGATE_CSV_HTTPS_URL, vpngate.VPNGATE_CSV_URL)
        self.assertNotIn(vpngate.VPNGATE_CSV_HTTP_URL, urls)

    def test_fetch_csv_any_never_touches_plain_http_by_default(self):
        calls = []

        def fetcher(url, timeout):
            calls.append(url)
            raise vpngate.VpnGateError("down")

        with mock.patch.dict(
            os.environ, {vpngate.ENV_CSV_URLS: "", vpngate.ENV_ALLOW_HTTP: ""}
        ), mock.patch.object(vpngate, "fetch_csv", side_effect=lambda **kw: fetcher(kw["url"], kw["timeout"])):
            with self.assertRaises(vpngate.VpnGateError):
                vpngate._fetch_csv_any(5.0, vpngate.VPNGATE_CSV_URL, None)
        self.assertEqual(calls, vpngate.csv_urls())
        self.assertNotIn(vpngate.VPNGATE_CSV_HTTP_URL, calls)

    def test_opt_in_puts_plain_http_after_every_tls_source(self):
        extra = "https://mine.test/v.csv, " + self.MIRRORS[1]
        with mock.patch.dict(
            os.environ, {vpngate.ENV_CSV_URLS: extra, vpngate.ENV_ALLOW_HTTP: "yes"}
        ):
            urls = vpngate.csv_urls()
        self.assertEqual(urls[:2], ["https://mine.test/v.csv", self.MIRRORS[1]])
        self.assertEqual(urls[-1], vpngate.VPNGATE_CSV_HTTP_URL)
        self.assertEqual(len(urls), len(set(urls)))
        self.assertTrue(all(url.startswith("https://") for url in urls[:-1]))
        for value in ("0", "no", "false", ""):
            with mock.patch.dict(
                os.environ, {vpngate.ENV_CSV_URLS: "", vpngate.ENV_ALLOW_HTTP: value}
            ):
                self.assertNotIn(vpngate.VPNGATE_CSV_HTTP_URL, vpngate.csv_urls(), value)

    def test_provider_tries_mirrors_when_primary_fails(self):
        header = (
            "*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,"
            "NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,"
            "OpenVPN_ConfigData_Base64\n"
        )
        calls = []

        def fetcher(url, timeout):
            calls.append(url)
            if url == self.MIRRORS[0]:
                return header + "*\n"
            raise vpn_providers.VpnProviderError(f"down: {url}")

        with mock.patch.dict(
            os.environ, {vpngate.ENV_CSV_URLS: "", vpngate.ENV_ALLOW_HTTP: ""}
        ), tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.VpnGateProvider(cache_dir=tmp, fetcher=fetcher)
            self.assertEqual(prov.fetch_servers(), [])
        self.assertEqual(calls[:2], [vpngate.VPNGATE_CSV_URL, self.MIRRORS[0]])
        self.assertNotIn(vpngate.VPNGATE_CSV_HTTP_URL, calls)


# ---------------------------------------------------------------------------
# #3: bounded reads
# ---------------------------------------------------------------------------


class ReadCappedTests(unittest.TestCase):
    def test_returns_body_within_limit(self):
        resp = _FakeResponse(b"abc", {"Content-Length": "3"})
        self.assertEqual(netio.read_capped(resp, 3), b"abc")
        self.assertEqual(resp.reads, [4])

    def test_rejects_declared_oversize_before_reading(self):
        resp = _FakeResponse(b"x", {"Content-Length": str(10 * 1024)})
        with self.assertRaises(netio.ResponseTooLarge):
            netio.read_capped(resp, 1024)
        self.assertEqual(resp.reads, [])

    def test_rejects_undeclared_oversize_without_buffering_it_all(self):
        resp = _FakeResponse(b"x" * 5000)
        with self.assertRaises(netio.ResponseTooLarge):
            netio.read_capped(resp, 1024)
        self.assertEqual(resp.reads, [1025])

    def test_garbage_content_length_is_ignored(self):
        resp = _FakeResponse(b"ok", {"Content-Length": "many"})
        self.assertEqual(netio.read_capped(resp, 10), b"ok")

    def test_works_without_headers_attribute(self):
        class Bare:
            def read(self, n):
                return b"y" * min(n, 2)

        self.assertEqual(netio.read_capped(Bare(), 8), b"yy")

    def test_is_a_value_error(self):
        self.assertTrue(issubclass(netio.ResponseTooLarge, ValueError))
        with self.assertRaises(ValueError):
            netio.read_capped(_FakeResponse(b"", {}), 0)


class CappedFetchersTests(unittest.TestCase):
    def test_provider_cache_conditional_fetch_caps_the_body(self):
        big = _FakeResponse(b"z" * 2048, {"Content-Length": "2048"})
        with mock.patch("urllib.request.urlopen", return_value=big):
            with self.assertRaises(provider_cache.TransientFetchError) as ctx:
                provider_cache.http_conditional_fetch("https://x.test/list", 1.0, max_bytes=1024)
        self.assertIn("limit", str(ctx.exception))
        small = _FakeResponse(b"hello", {})
        with mock.patch("urllib.request.urlopen", return_value=small):
            result = provider_cache.http_conditional_fetch("https://x.test/list", 1.0, max_bytes=1024)
        self.assertEqual(result.text, "hello")
        self.assertEqual(small.reads, [1025])

    def test_provider_cache_default_cap_is_the_csv_cap(self):
        resp = _FakeResponse(b"hi", {})
        with mock.patch("urllib.request.urlopen", return_value=resp):
            provider_cache.http_conditional_fetch("https://x.test/list", 1.0)
        self.assertEqual(resp.reads, [netio.MAX_CSV_BYTES + 1])

    def test_fetch_cached_threads_max_bytes_to_the_conditional_fetcher(self):
        resp = _FakeResponse(b"body", {})
        with tempfile.TemporaryDirectory() as tmp, mock.patch(
            "urllib.request.urlopen", return_value=resp
        ):
            result = provider_cache.fetch_cached(
                cache_dir=tmp,
                name="t.txt",
                urls=["https://x.test/t"],
                ttl=60.0,
                timeout=1.0,
                use_cache=False,
                max_bytes=99,
            )
        self.assertEqual(result.text, "body")
        self.assertEqual(resp.reads, [100])

    def test_vpn_providers_default_fetch_caps_the_body(self):
        big = _FakeResponse(b"z" * 300, {})
        with mock.patch("urllib.request.urlopen", return_value=big):
            with self.assertRaises(vpn_providers.VpnProviderError) as ctx:
                vpn_providers._default_fetch("https://x.test/doc", 1.0, max_bytes=256)
        self.assertIn("limit", str(ctx.exception))
        default = _FakeResponse(b"ok", {})
        with mock.patch("urllib.request.urlopen", return_value=default):
            self.assertEqual(vpn_providers._default_fetch("https://x.test/doc", 1.0), "ok")
        self.assertEqual(default.reads, [netio.MAX_DOCUMENT_BYTES + 1])

    def test_vpngate_provider_uses_the_csv_cap(self):
        seen = {}

        def fake_fetch_cached(**kwargs):
            seen.update(kwargs)
            return provider_cache.CachedFetch(
                "*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,"
                "NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,"
                "OpenVPN_ConfigData_Base64\n*\n",
                "network",
            )

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            vpn_providers.provider_cache, "fetch_cached", side_effect=fake_fetch_cached
        ):
            prov = vpn_providers.VpnGateProvider(cache_dir=tmp)
            self.assertEqual(prov.fetch_servers(), [])
        self.assertEqual(seen["max_bytes"], netio.MAX_CSV_BYTES)
        self.assertTrue(seen["urls"][0].startswith("https://"))

    def test_lazy_profile_fetches_use_the_ovpn_cap(self):
        resp = _FakeResponse(json.dumps({"openvpn_config_base64": ""}).encode(), {})
        with tempfile.TemporaryDirectory() as tmp, mock.patch(
            "urllib.request.urlopen", return_value=resp
        ):
            prov = vpn_providers.VpnGateMirrorProvider(cache_dir=tmp)
            resolver = prov._make_resolver("configs/x.json")
            with self.assertRaises(vpn_providers.VpnProviderError):
                resolver(1.0)
        self.assertEqual(resp.reads, [netio.MAX_OVPN_BYTES + 1])

    def test_injected_fetcher_is_called_plainly(self):
        calls = []

        def fetcher(url, timeout):
            calls.append((url, timeout))
            return "x"

        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.RiseupProvider(cache_dir=tmp, fetcher=fetcher)
            self.assertEqual(prov._fetch_limited("https://x.test/a", 2.0, 10), "x")
        self.assertEqual(calls, [("https://x.test/a", 2.0)])

    def test_vpngate_default_fetch_caps_at_csv_size(self):
        resp = _FakeResponse(b"HostName", {})
        with mock.patch("urllib.request.urlopen", return_value=resp):
            self.assertEqual(vpngate._default_fetch("https://x.test/csv", 1.0), "HostName")
        self.assertEqual(resp.reads, [netio.MAX_CSV_BYTES + 1])
        oversized = _FakeResponse(b"x", {"Content-Length": str(netio.MAX_CSV_BYTES + 1)})
        with mock.patch("urllib.request.urlopen", return_value=oversized):
            with self.assertRaises(vpngate.VpnGateError):
                vpngate.fetch_csv(timeout=1.0, url="https://x.test/csv")

    def test_mirror_pool_fetch_uses_the_document_cap(self):
        resp = _FakeResponse(b"{}", {})
        with mock.patch("urllib.request.urlopen", return_value=resp):
            self.assertEqual(vpngate.fetch_mirror_pool_servers("US", timeout=1.0), [])
        self.assertEqual(resp.reads, [netio.MAX_DOCUMENT_BYTES + 1])


class GeoCapTests(unittest.TestCase):
    def test_http_get_caps_and_maps_to_geo_error(self):
        class Opener:
            def __init__(self, resp):
                self.resp = resp

            def open(self, request, timeout):
                return self.resp

        ok = _FakeResponse(b'{"status":"success"}', {})
        self.assertEqual(geo._http_get("http://ip-api.com/json/", Opener(ok), 1.0), b'{"status":"success"}')
        self.assertEqual(ok.reads, [netio.MAX_GEO_BYTES + 1])
        big = _FakeResponse(b"x" * (netio.MAX_GEO_BYTES + 5), {})
        with self.assertRaises(geo.GeoLookupError) as ctx:
            geo._http_get("http://ip-api.com/json/", Opener(big), 1.0)
        self.assertIn("limit", str(ctx.exception))

    def test_location_batch_caps_the_body(self):
        rows = json.dumps([{"query": "1.1.1.1", "status": "success", "city": "X"}]).encode()
        ok = _FakeResponse(rows, {})
        opener = mock.Mock()
        opener.open.return_value = ok
        with mock.patch.object(geo.urllib.request, "build_opener", return_value=opener):
            self.assertEqual(geo._fetch_location_batch(["1.1.1.1"], 1.0)[0]["city"], "X")
        self.assertEqual(ok.reads, [netio.MAX_GEO_BYTES + 1])
        big = _FakeResponse(b"[", {"Content-Length": str(netio.MAX_GEO_BYTES * 4)})
        opener.open.return_value = big
        with mock.patch.object(geo.urllib.request, "build_opener", return_value=opener):
            with self.assertRaises(geo.GeoLookupError):
                geo._fetch_location_batch(["1.1.1.1"], 1.0)
        self.assertEqual(big.reads, [])


# ---------------------------------------------------------------------------
# #5: share URL token
# ---------------------------------------------------------------------------


class ShareTokenTests(unittest.TestCase):
    def test_profile_url_includes_token_segment(self):
        self.assertEqual(
            share.profile_url("10.0.0.2", 8099, "us-vpn.ovpn", "t0k en"),
            "http://10.0.0.2:8099/t0k%20en/us-vpn.ovpn",
        )
        self.assertEqual(
            share.profile_url("fe80::1", 8099, "us-vpn.ovpn"),
            "http://[fe80::1]:8099/us-vpn.ovpn",
        )

    def test_handler_only_accepts_tokenised_paths(self):
        handler = share._handler_for(b"x", "us-vpn.ovpn", {"served": 0}, token="abc")
        probe = handler.__new__(handler)
        for path, expected in (
            ("/abc/us-vpn.ovpn", True),
            ("/abc", True),
            ("/abc/", True),
            ("/abc/profile.ovpn", True),
            ("/us-vpn.ovpn", False),
            ("/", False),
            ("/abd/us-vpn.ovpn", False),
            ("/abc/other.ovpn", False),
            ("/abc/us-vpn.ovpn?x=1", True),
        ):
            probe.path = path
            self.assertIs(probe._allowed(), expected, path)


class _Trace:
    """Context-manager response carrying a Cloudflare trace body."""

    def __init__(self, ip: str, loc: str) -> None:
        self.body = f"fl=1\nip={ip}\nloc={loc}\n".encode()

    def __enter__(self) -> "_Trace":
        return self

    def __exit__(self, *exc: Any) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        return self.body


class TraceHedgeTests(unittest.TestCase):
    def test_stalled_primary_is_hedged_to_the_second_address(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)
        seen: List[str] = []

        def urlopen(request: Any, timeout: float) -> _Trace:
            seen.append(request.full_url)
            if request.full_url == geo.TRACE_URL:
                release.wait(5)
                raise urllib.error.URLError("stalled")
            return _Trace("203.0.113.9", "de")

        started = time.monotonic()
        with mock.patch.object(urllib.request, "urlopen", side_effect=urlopen):
            info = geo.trace_lookup(timeout=5.0, hedge_delay=0.05)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual((info.ip, info.country_code, info.source), ("203.0.113.9", "DE", "cloudflare-trace"))
        self.assertEqual(seen, [geo.TRACE_URL, geo.TRACE_FALLBACK_URL])
        self.assertTrue(geo.TRACE_FALLBACK_URL.startswith("https://1.0.0.1/"))

    def test_fast_primary_never_touches_the_fallback(self) -> None:
        seen: List[str] = []

        def urlopen(request: Any, timeout: float) -> _Trace:
            seen.append(request.full_url)
            return _Trace("198.51.100.1", "us")

        with mock.patch.object(urllib.request, "urlopen", side_effect=urlopen):
            self.assertEqual(geo.trace_lookup().country_code, "US")
        self.assertEqual(seen, [geo.TRACE_URL])

    def test_whole_lookup_respects_the_timeout(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)

        def urlopen(request: Any, timeout: float) -> _Trace:
            release.wait(5)
            raise urllib.error.URLError("stalled")

        started = time.monotonic()
        with mock.patch.object(urllib.request, "urlopen", side_effect=urlopen):
            with self.assertRaises(geo.GeoLookupError) as caught:
                geo.trace_lookup(timeout=0.3, hedge_delay=0.05)
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertIn(geo.TRACE_URL, str(caught.exception))
        self.assertIn(geo.TRACE_FALLBACK_URL, str(caught.exception))


class FastEgressProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        geo.clear_cache()
        self.addCleanup(geo.clear_cache)

    def test_first_tls_answer_wins_and_plain_http_is_never_asked(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)

        def slow_ipinfo(ip: Any, opener: Any, timeout: float) -> geo.GeoInfo:
            release.wait(5)
            raise geo.GeoLookupError("late")

        def urlopen(request: Any, timeout: float) -> _Trace:
            return _Trace("192.0.2.7", "us")

        with mock.patch.object(geo, "_lookup_ipinfo", side_effect=slow_ipinfo), \
                mock.patch.object(geo, "_lookup_ip_api", side_effect=AssertionError("plain HTTP")) as plain, \
                mock.patch.object(geo, "_lookup_httpbin", side_effect=AssertionError("httpbin")), \
                mock.patch.object(urllib.request, "urlopen", side_effect=urlopen):
            started = time.monotonic()
            info = geo.fast_egress_probe(timeout=3.0)
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertEqual((info.ip, info.country_code), ("192.0.2.7", "US"))
        plain.assert_not_called()

    def test_all_sources_failing_raises_and_caches_only_on_request(self) -> None:
        with mock.patch.object(geo, "_lookup_ipinfo", side_effect=geo.GeoLookupError("down")), \
                mock.patch.object(urllib.request, "urlopen", side_effect=urllib.error.URLError("refused")):
            with self.assertRaises(geo.GeoLookupError) as caught:
                geo.fast_egress_probe(timeout=1.0)
        self.assertIn("all egress probes failed", str(caught.exception))

        answer = geo.GeoInfo(ip="192.0.2.8", country_code="NL", source="ipinfo.io")
        with mock.patch.object(geo, "_lookup_ipinfo", return_value=answer), \
                mock.patch.object(urllib.request, "urlopen", side_effect=urllib.error.URLError("x")):
            self.assertEqual(geo.fast_egress_probe(), answer)
            self.assertIsNone(geo._cache_get(("", "")))
            self.assertEqual(geo.fast_egress_probe(use_cache=True), answer)
        self.assertEqual(geo._cache_get(("", "")), answer)


if __name__ == "__main__":
    unittest.main()
