"""Hermetic unit tests for the us_proxy package.

Everything here runs offline: network entry points are replaced with fakes and
``subprocess``/``os.kill`` are never allowed to touch the real host.
"""

from __future__ import annotations

import asyncio
import contextlib
import base64
import errno
import io
import json
import os
import signal
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from us_proxy import cli, geo, pool as pool_module, server as server_module
from us_proxy import system_proxy, tor_backend, vpngate, vpn_backend
from us_proxy import latency


# ---------------------------------------------------------------------------
# fakes and helpers
# ---------------------------------------------------------------------------


class FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload

    def read(self, size: int = -1) -> bytes:
        return self.payload if size is None or size < 0 else self.payload[:size]

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *exc_info) -> bool:
        return False


class TraceResponse(FakeResponse):
    """Fake ``urlopen`` result for the plain-text trace endpoint."""

    def __init__(self, payload: bytes) -> None:
        super().__init__(payload)
        self.read_sizes = []

    def read(self, size: int = -1) -> bytes:
        self.read_sizes.append(size)
        return self.payload if size < 0 else self.payload[:size]


class FakeOpener:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        return FakeResponse(self.payload)


class RaisingOpener:
    def __init__(self, error: Exception) -> None:
        self.error = error

    def open(self, request, timeout=None):
        raise self.error


class FakeWriter:
    """Minimal asyncio.StreamWriter stand-in that records written bytes."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.closed = False

    def write(self, data) -> None:
        self.data.extend(bytes(data))

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


def make_stream_reader(data: bytes = b"") -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    if data:
        reader.feed_data(data)
    reader.feed_eof()
    return reader


class FakeExecutor:
    """Callable that mimics ``subprocess.run(capture_output=True, text=True)``."""

    def __init__(self, handler) -> None:
        self.handler = handler
        self.calls = []

    def __call__(self, args, **kwargs):
        command = list(args)
        self.calls.append(command)
        stdout, returncode = self.handler(command)
        return SimpleNamespace(stdout=stdout, stderr="", returncode=returncode)


def module_default_executor_ok(command):
    return ("", 0)


class FakeProcess:
    def __init__(self, returncode=None) -> None:
        self.returncode = returncode

    def poll(self):
        return self.returncode


BLOB = base64.b64encode(b"client\ndev tun\nproto udp\n").decode()


def csv_row(
    hostname="vpn1",
    ip="1.1.1.1",
    score="100",
    ping="10",
    speed="8000000",
    country="United States",
    code="US",
    message="ok",
    blob=BLOB,
) -> str:
    fields = [
        hostname,
        ip,
        score,
        ping,
        speed,
        country,
        code,
        "5",
        "100",
        "10",
        "100",
        "2weeks",
        "op",
        message,
        blob,
    ]
    return ",".join(fields)


def csv_text(*rows: str) -> str:
    header = "# " + ",".join(vpngate.COLUMNS)
    return "\n".join(["*vpn_servers", header, *rows, "*"]) + "\n"


# ---------------------------------------------------------------------------
# geo
# ---------------------------------------------------------------------------


class TestGeoInfo(unittest.TestCase):
    def test_defaults_and_is_us(self):
        info = geo.GeoInfo(ip="1.2.3.4")
        self.assertEqual(info.ip, "1.2.3.4")
        self.assertFalse(info.is_us)
        self.assertTrue(geo.GeoInfo(ip="1.2.3.4", country_code="us").is_us)
        self.assertTrue(geo.GeoInfo(ip="1.2.3.4", country_code="US").is_us)

    def test_to_dict_roundtrip(self):
        info = geo.GeoInfo(ip="1.2.3.4", country_code="US", city="Austin", isp="Test")
        data = info.to_dict()
        self.assertEqual(data["ip"], "1.2.3.4")
        self.assertEqual(data["city"], "Austin")
        self.assertEqual(data["isp"], "Test")


class TestGeoLookups(unittest.TestCase):
    def setUp(self):
        geo.clear_cache()

    def tearDown(self):
        geo.clear_cache()

    def test_lookup_ip_api_parses_payload(self):
        payload = json.dumps(
            {
                "status": "success",
                "query": "1.2.3.4",
                "country": "United States",
                "countryCode": "US",
                "regionName": "California",
                "city": "San Jose",
                "zip": "95101",
                "lat": 37.3,
                "lon": -121.9,
                "timezone": "America/Los_Angeles",
                "isp": "Example ISP",
                "org": "Example Org",
                "as": "AS123 Example",
            }
        ).encode()
        info = geo._lookup_ip_api(None, FakeOpener(payload), 1.0)
        self.assertEqual(info.ip, "1.2.3.4")
        self.assertTrue(info.is_us)
        self.assertEqual(info.city, "San Jose")
        self.assertAlmostEqual(info.latitude, 37.3)
        self.assertEqual(info.source, "ip-api.com")

    def test_lookup_ip_api_failure_status(self):
        payload = json.dumps({"status": "fail", "message": "private range"}).encode()
        with self.assertRaises(geo.GeoLookupError):
            geo._lookup_ip_api(None, FakeOpener(payload), 1.0)

    def test_lookup_ipinfo_parses_location(self):
        payload = json.dumps(
            {
                "ip": "8.8.8.8",
                "country": "US",
                "region": "California",
                "city": "Mountain View",
                "loc": "37.4,-122.1",
                "org": "AS15169 Google",
            }
        ).encode()
        opener = FakeOpener(payload)
        info = geo._lookup_ipinfo(None, opener, 1.0)
        self.assertEqual(info.country_code, "US")
        self.assertAlmostEqual(info.latitude, 37.4)
        self.assertAlmostEqual(info.longitude, -122.1)
        self.assertEqual(info.source, "ipinfo.io")
        self.assertIn("ipinfo.io", opener.requests[0].full_url)

    def test_lookup_ipinfo_without_ip_uses_json_endpoint(self):
        payload = json.dumps({"ip": "9.9.9.9", "country": "DE"}).encode()
        opener = FakeOpener(payload)
        info = geo._lookup_ipinfo(None, opener, 1.0)
        self.assertEqual(opener.requests[0].full_url, geo.IPINFO_URL)
        self.assertEqual(info.country_code, "DE")

    def test_lookup_httpbin_splits_origin_chain(self):
        payload = json.dumps({"origin": "1.2.3.4, 10.0.0.1"}).encode()
        info = geo._lookup_httpbin(None, FakeOpener(payload), 1.0)
        self.assertEqual(info.ip, "1.2.3.4")
        self.assertEqual(info.source, "httpbin.org")

    def test_lookup_httpbin_rejects_specific_ip(self):
        with self.assertRaises(geo.GeoLookupError):
            geo._lookup_httpbin("1.2.3.4", FakeOpener(b"{}"), 1.0)

    def test_http_get_http_error_maps_to_lookup_error(self):
        error = urllib.error.HTTPError("http://x", 503, "boom", {}, None)
        with self.assertRaises(geo.GeoLookupError):
            geo._http_get("http://x", RaisingOpener(error), 1.0)

    def test_get_geo_asks_the_tls_provider_first(self):
        # ipinfo.io (HTTPS) answers before ip-api.com (plain HTTP) is tried:
        # the result verifies an untrusted relay's exit country.
        info = geo.GeoInfo(ip="9.9.9.9", country_code="US", source="ipinfo.io")
        with mock.patch.object(geo, "_lookup_ip_api") as plaintext:
            with mock.patch.object(geo, "_lookup_ipinfo", return_value=info):
                self.assertEqual(geo.get_geo(use_cache=False), info)
        plaintext.assert_not_called()

    def test_get_geo_falls_back_to_next_provider(self):
        info = geo.GeoInfo(ip="9.9.9.9", country_code="US", source="ip-api.com")
        with mock.patch.object(geo, "_lookup_ipinfo", side_effect=geo.GeoLookupError("down")):
            with mock.patch.object(geo, "_lookup_ip_api", return_value=info) as fallback:
                self.assertEqual(geo.get_geo(use_cache=False), info)
        fallback.assert_called_once()

    def test_get_geo_all_providers_failing(self):
        with mock.patch.object(geo, "_lookup_ip_api", side_effect=geo.GeoLookupError("a")):
            with mock.patch.object(geo, "_lookup_ipinfo", side_effect=geo.GeoLookupError("b")):
                with mock.patch.object(geo, "_lookup_httpbin", side_effect=geo.GeoLookupError("c")):
                    with self.assertRaises(geo.GeoLookupError) as caught:
                        geo.get_geo()
        self.assertIn("all geolocation providers failed", str(caught.exception))

    def test_get_geo_caches_and_can_bypass(self):
        info = geo.GeoInfo(ip="5.5.5.5", country_code="US")
        with mock.patch.object(geo, "_lookup_ipinfo", return_value=info) as lookup:
            self.assertEqual(geo.get_geo(), info)
            self.assertEqual(geo.get_geo(), info)
            self.assertEqual(lookup.call_count, 1)
            geo.get_geo(use_cache=False)
            self.assertEqual(lookup.call_count, 2)
            geo.clear_cache()
            geo.get_geo()
            self.assertEqual(lookup.call_count, 3)

    def test_get_public_ip_uses_proxy_kwarg(self):
        info = geo.GeoInfo(ip="7.7.7.7")
        with mock.patch.object(geo, "get_geo", return_value=info) as lookup:
            self.assertEqual(geo.get_public_ip(proxy="http://127.0.0.1:8080"), "7.7.7.7")
        lookup.assert_called_once_with(
            None, proxy="http://127.0.0.1:8080", timeout=geo.DEFAULT_TIMEOUT, use_cache=True
        )

    def test_is_us_ip(self):
        with mock.patch.object(geo, "get_geo", return_value=geo.GeoInfo(ip="1.1.1.1", country_code="US")):
            self.assertTrue(geo.is_us_ip())
        with mock.patch.object(geo, "get_geo", return_value=geo.GeoInfo(ip="1.1.1.1", country_code="JP")):
            self.assertFalse(geo.is_us_ip())
        with mock.patch.object(geo, "get_geo", side_effect=geo.GeoLookupError("down")):
            self.assertFalse(geo.is_us_ip())

    def test_parse_proxy_rejects_missing_host(self):
        with self.assertRaises(geo.GeoLookupError):
            geo._parse_proxy("http://")

    def test_build_opener_accepts_http_and_socks(self):
        self.assertIsNotNone(geo._build_opener("http://127.0.0.1:8080"))
        self.assertIsNotNone(geo._build_opener("socks5h://127.0.0.1:9050"))
        self.assertIsNotNone(geo._build_opener(None))

    def test_socks_destination_encodes_addresses(self):
        self.assertEqual(geo._socks_destination("1.2.3.4", 80)[:1], b"\x01")
        self.assertEqual(geo._socks_destination("::1", 80)[:1], b"\x04")
        self.assertEqual(geo._socks_destination("example.com", 443)[:1], b"\x03")

    def test_trace_lookup_parses_the_cloudflare_payload(self):
        response = TraceResponse(b"fl=1f2\nip=1.2.3.4\nloc=SG\nts=1.0\n")
        with mock.patch.object(
            urllib.request, "urlopen", return_value=response
        ) as urlopen:
            info = geo.trace_lookup()
        self.assertEqual(
            info,
            geo.GeoInfo(
                ip="1.2.3.4",
                country="SG",
                country_code="SG",
                source="cloudflare-trace",
            ),
        )
        self.assertEqual(info.source, "cloudflare-trace")
        self.assertEqual(response.read_sizes, [geo.TRACE_MAX_BYTES])
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, geo.TRACE_URL)
        self.assertEqual(request.get_header("User-agent"), geo.USER_AGENT)
        self.assertEqual(urlopen.call_args.kwargs["timeout"], geo.TRACE_TIMEOUT)

    def test_trace_lookup_needs_both_ip_and_loc(self):
        for payload in (b"ip=1.2.3.4\n", b"loc=SG\n", b"not a trace payload\n"):
            with self.subTest(payload=payload):
                with mock.patch.object(
                    urllib.request, "urlopen", return_value=TraceResponse(payload)
                ):
                    with self.assertRaises(geo.GeoLookupError):
                        geo.trace_lookup()

    def test_trace_lookup_maps_transport_errors(self):
        with mock.patch.object(
            urllib.request, "urlopen", side_effect=urllib.error.URLError("refused")
        ):
            with self.assertRaises(geo.GeoLookupError) as caught:
                geo.trace_lookup()
        self.assertIn(geo.TRACE_URL, str(caught.exception))
        self.assertIn("refused", str(caught.exception))


# ---------------------------------------------------------------------------
# vpngate
# ---------------------------------------------------------------------------


class TestVpnGate(unittest.TestCase):
    def test_decode_config(self):
        self.assertEqual(
            vpngate.decode_config(BLOB), "client\ndev tun\nproto udp\n"
        )
        self.assertEqual(vpngate.decode_config(""), "")
        self.assertEqual(vpngate.decode_config("   "), "")

    def test_decode_config_tolerates_padding_and_whitespace(self):
        wrapped = BLOB[:8] + "\n" + BLOB[8:]
        self.assertEqual(vpngate.decode_config(wrapped), "client\ndev tun\nproto udp\n")

    def test_server_properties(self):
        server = vpngate.VpnGateServer(
            hostname="vpn1",
            ip="1.1.1.1",
            score=100,
            ping=10,
            speed=4_000_000,
            country_short="us",
            config_base64=BLOB,
        )
        self.assertTrue(server.is_us)
        self.assertEqual(server.speed_mbps, 0.5)
        self.assertEqual(server.config, "client\ndev tun\nproto udp\n")
        data = server.to_dict()
        self.assertEqual(data["ip"], "1.1.1.1")
        self.assertEqual(data["speed_mbps"], 0.5)
        self.assertNotIn("config_base64", data)

    def test_parse_csv_filters_by_country(self):
        text = csv_text(csv_row(), csv_row(hostname="vpn2", ip="2.2.2.2", country="Japan", code="JP"))
        us_servers = vpngate.parse_csv(text, country="US")
        self.assertEqual(len(us_servers), 1)
        self.assertEqual(us_servers[0].hostname, "vpn1")
        self.assertEqual(us_servers[0].score, 100)
        self.assertEqual(us_servers[0].speed, 8_000_000)
        self.assertEqual(len(vpngate.parse_csv(text, country=None)), 2)

    def test_parse_csv_folds_extra_commas_into_message(self):
        row = csv_row(message="hello, world")
        servers = vpngate.parse_csv(csv_text(row), country="US")
        self.assertEqual(len(servers), 1)
        self.assertEqual(servers[0].message, "hello, world")
        self.assertEqual(servers[0].config, "client\ndev tun\nproto udp\n")

    def test_parse_csv_skips_short_and_comment_rows(self):
        text = "\n".join(
            [
                "*vpn_servers",
                "# " + ",".join(vpngate.COLUMNS),
                "# comment",
                "too,few",
                csv_row(),
                "*",
                "",
            ]
        )
        self.assertEqual(len(vpngate.parse_csv(text, country="US")), 1)

    def test_sort_servers(self):
        servers = [
            vpngate.VpnGateServer("a", "1.1.1.1", score=10, ping=50, speed=100),
            vpngate.VpnGateServer("b", "2.2.2.2", score=30, ping=10, speed=300),
            vpngate.VpnGateServer("c", "3.3.3.3", score=20, ping=5, speed=200),
        ]
        self.assertEqual([s.hostname for s in vpngate.sort_servers(servers)], ["b", "c", "a"])
        self.assertEqual([s.hostname for s in vpngate.sort_servers(servers, "ping")], ["c", "b", "a"])
        self.assertEqual([s.hostname for s in vpngate.sort_servers(servers, "speed")], ["b", "c", "a"])
        with self.assertRaises(ValueError):
            vpngate.sort_servers(servers, "nope")

    def test_fetch_csv_rejects_garbage_and_errors(self):
        with self.assertRaises(vpngate.VpnGateError):
            vpngate.fetch_csv(fetcher=lambda url, timeout: "not a csv")
        with self.assertRaises(vpngate.VpnGateError):
            vpngate.fetch_csv(fetcher=lambda url, timeout: (_ for _ in ()).throw(OSError("down")))

    def test_get_us_servers_uses_cache_as_fallback(self):
        text = csv_text(csv_row())
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "vpngate.csv"
            servers = vpngate.get_us_servers(
                fetcher=lambda url, timeout: text, cache_path=cache
            )
            self.assertEqual(len(servers), 1)
            self.assertTrue(cache.exists())

            def failing(url, timeout):
                raise OSError("offline")

            cached = vpngate.get_us_servers(fetcher=failing, cache_path=cache)
            self.assertEqual(len(cached), 1)
            self.assertEqual(cached[0].ip, "1.1.1.1")

    def test_get_us_servers_limit(self):
        text = csv_text(csv_row(ip="1.1.1.1"), csv_row(ip="2.2.2.2", score="90"))
        with tempfile.TemporaryDirectory() as tmp:
            servers = vpngate.get_us_servers(
                limit=1,
                fetcher=lambda url, timeout: text,
                cache_path=Path(tmp) / "c.csv",
            )
        self.assertEqual(len(servers), 1)

    def test_export_ovpn_without_config_raises(self):
        server = vpngate.VpnGateServer(hostname="vpn1", ip="1.1.1.1")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(vpngate.VpnGateError):
                vpngate.export_ovpn(server, Path(tmp) / "x.ovpn")

    def test_export_ovpn_check_binary_requires_openvpn(self):
        server = vpngate.VpnGateServer(hostname="vpn1", ip="1.1.1.1", config_base64=BLOB)
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(vpngate, "require_openvpn", side_effect=vpngate.OpenVpnNotFoundError("missing")):
                with self.assertRaises(vpngate.OpenVpnNotFoundError):
                    vpngate.export_ovpn(server, Path(tmp) / "x.ovpn", check_binary=True)

    def test_require_openvpn_missing_and_present(self):
        with mock.patch.object(vpngate.shutil, "which", return_value=None):
            with self.assertRaises(vpngate.OpenVpnNotFoundError):
                vpngate.require_openvpn()
        with mock.patch.object(vpngate.shutil, "which", return_value="/usr/local/bin/openvpn"):
            self.assertEqual(vpngate.require_openvpn(), "/usr/local/bin/openvpn")

    def test_openvpn_available(self):
        with mock.patch.object(vpngate, "openvpn_path", return_value="/usr/bin/openvpn"):
            self.assertTrue(vpngate.openvpn_available())
        with mock.patch.object(vpngate, "openvpn_path", return_value=None):
            self.assertFalse(vpngate.openvpn_available())


# ---------------------------------------------------------------------------
# vpn_backend
# ---------------------------------------------------------------------------

US_GEO = geo.GeoInfo(
    ip="47.185.19.135",
    country="United States",
    country_code="US",
    city="Fort Worth",
    isp="VPNGate",
)
DE_GEO = geo.GeoInfo(ip="203.0.113.5", country="Germany", country_code="DE", city="Berlin")
FAKE_OPENVPN = "/opt/homebrew/sbin/openvpn"


def openvpn_config(
    ip="1.1.1.1",
    port="1194",
    proto="udp",
    ca="CA-BLOCK",
    cert="CERT-BLOCK",
    key="KEY-BLOCK",
) -> str:
    return (
        "client\n"
        "dev tun\n"
        f"proto {proto}\n"
        f"remote {ip} {port}\n"
        "resolv-retry infinite\n"
        "nobind\n"
        "cipher AES-128-CBC\n"
        "auth SHA1\n"
        "<ca>\n"
        f"{ca}\n"
        "</ca>\n"
        "<cert>\n"
        f"{cert}\n"
        "</cert>\n"
        "<key>\n"
        f"{key}\n"
        "</key>\n"
    )


def vpn_server(
    ip="1.1.1.1",
    port="1194",
    proto="udp",
    hostname=None,
    ca="CA-BLOCK",
    cert="CERT-BLOCK",
    key="KEY-BLOCK",
) -> vpngate.VpnGateServer:
    text = openvpn_config(ip=ip, port=port, proto=proto, ca=ca, cert=cert, key=key)
    return vpngate.VpnGateServer(
        hostname=hostname or f"vpn-{ip}",
        ip=ip,
        score=100,
        ping=10,
        speed=8_000_000,
        country_short="US",
        config_base64=base64.b64encode(text.encode()).decode(),
    )


def crlf(text: str) -> str:
    """Re-encode a profile's line endings the way VPNGate's CSV really does."""
    return text.replace("\n", "\r\n")


def crlf_server(
    ip="1.1.1.1",
    port="1194",
    proto="udp",
    ca="CA-BLOCK",
    cert="CERT-BLOCK",
    key="KEY-BLOCK",
) -> vpngate.VpnGateServer:
    """A candidate whose decoded config uses CRLF endings, as the live CSV does."""
    text = crlf(
        openvpn_config(ip=ip, port=port, proto=proto, ca=ca, cert=cert, key=key)
    )
    return vpngate.VpnGateServer(
        hostname=f"vpn-{ip}",
        ip=ip,
        score=100,
        ping=10,
        speed=8_000_000,
        country_short="US",
        config_base64=base64.b64encode(text.encode()).decode(),
    )


def unusable_server(ip="174.85.114.42", tag=None, hostname=None):
    """A candidate the flaky CSV sometimes yields: no config, or one missing a block."""
    if tag is None:
        return vpngate.VpnGateServer(hostname=hostname or f"vpn-{ip}", ip=ip)

    text = openvpn_config(ip=ip)
    block = vpn_backend.extract_inline_block(text, tag)
    text = text.replace(block + "\n", "")
    return vpngate.VpnGateServer(
        hostname=hostname or f"vpn-{ip}",
        ip=ip,
        score=100,
        ping=10,
        speed=8_000_000,
        country_short="US",
        config_base64=base64.b64encode(text.encode()).decode(),
    )


class FakePrivilegedRunner:
    """Records privileged command batches instead of touching the system."""

    def __init__(self, on_run=None) -> None:
        self.calls = []
        self._on_run = on_run

    def __call__(self, commands):
        batch = [list(command) for command in commands]
        self.calls.append(batch)
        if self._on_run is not None:
            self._on_run(batch)
        return SimpleNamespace(returncode=0, stdout="", stderr="")


def busy_runner(commands):  # pragma: no cover - only reached on a regression
    raise AssertionError(f"a privileged command was not expected: {commands}")


class TestVpnProfile(unittest.TestCase):
    def test_extract_inline_block_handles_crlf_and_blank_lines(self):
        config = crlf(openvpn_config(ca="CA-FIRST\n\nCA-SECOND"))
        self.assertIn("\r\n", config)
        for tag in ("ca", "cert", "key"):
            block = vpn_backend.extract_inline_block(config, tag)
            self.assertIn(f"<{tag}>", block, f"{tag} block was not found under CRLF")
            self.assertIn(f"</{tag}>", block)
            self.assertNotIn("\r", block)

        ca_block = vpn_backend.extract_inline_block(config, "ca")
        self.assertIn("CA-FIRST", ca_block)
        self.assertIn("CA-SECOND", ca_block)
        self.assertFalse(ca_block.endswith("\n"))
        self.assertEqual(vpn_backend.extract_inline_block(config, "tls"), "")

    def test_build_profile_accepts_crlf_configs_and_writes_lf(self):
        servers = [
            crlf_server(ip="1.1.1.1", port="995", proto="tcp"),
            crlf_server(ip="2.2.2.2", port="1197", proto="udp"),
            crlf_server(ip="3.3.3.3"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            target = backend.build_profile(servers, Path(tmp) / "profile.ovpn")
            raw = target.read_bytes()

        self.assertNotIn(b"\r", raw, "the merged profile must be written with plain LF")
        self.assertEqual(backend.skipped_candidates, [])
        self.assertEqual(len(backend.usable_candidates), 3)
        text = raw.decode("utf-8")
        self.assertEqual(text.count("<ca>"), 1)
        self.assertEqual(text.count("<cert>"), 1)
        self.assertEqual(text.count("<key>"), 1)
        self.assertIn("<ca>\nCA-BLOCK\n</ca>", text)
        self.assertIn("remote 1.1.1.1 995 tcp", text)
        self.assertIn("remote 2.2.2.2 1197 udp", text)
        self.assertIn("remote 3.3.3.3 1194 udp", text)

    def test_server_endpoint_parses_a_crlf_config(self):
        text = crlf(openvpn_config(ip="9.9.9.9", port="443", proto="tcp"))
        server = vpngate.VpnGateServer(
            hostname="vpn9",
            ip="",
            config_base64=base64.b64encode(text.encode()).decode(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            from_remote_line = backend.server_endpoint(server)
            from_ip = backend.server_endpoint(
                crlf_server(ip="9.9.9.9", port="443", proto="tcp")
            )
        self.assertEqual(from_remote_line["ip"], "9.9.9.9")
        self.assertEqual(from_remote_line["port"], 443)
        self.assertEqual(from_remote_line["proto"], "tcp")
        self.assertEqual(from_ip["ip"], "9.9.9.9")
        self.assertEqual(from_ip["port"], 443)
        self.assertEqual(from_ip["proto"], "tcp")

    def test_build_profile_merges_servers_into_one_file(self):
        servers = [
            vpn_server(ip="1.1.1.1", port="995", proto="tcp"),
            vpn_server(ip="2.2.2.2", port="1197", proto="udp"),
            vpn_server(ip="3.3.3.3"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            path = backend.build_profile(servers, Path(tmp) / "profile.ovpn")
            text = path.read_text(encoding="utf-8")

        self.assertEqual(text.count("<ca>"), 1)
        self.assertEqual(text.count("<cert>"), 1)
        self.assertEqual(text.count("<key>"), 1)
        self.assertIn("remote 1.1.1.1 995 tcp", text)
        self.assertIn("remote 2.2.2.2 1197 udp", text)
        self.assertIn("remote 3.3.3.3 1194 udp", text)
        self.assertIn("auth-user-pass " + str(backend.credentials_file), text)
        for directive in (
            "client",
            "dev tun",
            "nobind",
            "persist-tun",
            "resolv-retry infinite",
            "ping 10",
            "ping-restart 60",
            "data-ciphers AES-128-CBC",
            "data-ciphers-fallback AES-128-CBC",
            "auth SHA1",
            "cipher AES-128-CBC",
            "verb 3",
        ):
            self.assertIn(f"\n{directive}\n", "\n" + text)

    def test_build_profile_never_sets_a_global_proto(self):
        servers = [
            vpn_server(ip="1.1.1.1", port="995", proto="tcp"),
            vpn_server(ip="2.2.2.2", port="1197", proto="udp"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            text = backend.build_profile(servers, Path(tmp) / "p.ovpn").read_text("utf-8")
        self.assertFalse(
            [line for line in text.splitlines() if line.startswith("proto ")],
            "a global proto directive would break per-remote failover",
        )

    def test_build_profile_requires_identical_blocks(self):
        servers = [vpn_server(ip="1.1.1.1"), vpn_server(ip="2.2.2.2", key="OTHER-KEY")]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            with self.assertRaises(vpn_backend.VpnBackendError) as caught:
                backend.build_profile(servers, Path(tmp) / "p.ovpn")
        self.assertIn("<key>", str(caught.exception))
        self.assertFalse((Path(tmp) / "p.ovpn").exists())

    def test_build_profile_rejects_missing_blocks_and_empty_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            with self.assertRaises(vpn_backend.VpnBackendError):
                backend.build_profile([], Path(tmp) / "p.ovpn")
            empty_config = vpngate.VpnGateServer(hostname="vpn1", ip="1.1.1.1")
            with self.assertRaises(vpn_backend.VpnBackendError):
                backend.build_profile([empty_config], Path(tmp) / "p.ovpn")
            no_ca = vpngate.VpnGateServer(
                hostname="vpn2",
                ip="2.2.2.2",
                config_base64=base64.b64encode(b"client\ndev tun\n").decode(),
            )
            with self.assertRaises(vpn_backend.VpnBackendError):
                backend.build_profile([no_ca], Path(tmp) / "p.ovpn")

    def test_build_profile_skips_a_candidate_with_no_config(self):
        servers = [unusable_server(ip="174.85.114.42"), vpn_server(ip="9.9.9.9")]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            text = backend.build_profile(servers, Path(tmp) / "p.ovpn").read_text("utf-8")
            skipped = list(backend.skipped_candidates)

        self.assertEqual(skipped, ["174.85.114.42: no OpenVPN config"])
        self.assertEqual(text.count("<ca>"), 1)
        self.assertIn("remote 9.9.9.9 1194 udp", text)
        self.assertNotIn("174.85.114.42", text)

    def test_build_profile_skips_a_candidate_missing_only_ca(self):
        servers = [unusable_server(ip="2.2.2.2", tag="ca"), vpn_server(ip="9.9.9.9")]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            text = backend.build_profile(servers, Path(tmp) / "p.ovpn").read_text("utf-8")

        self.assertEqual(backend.skipped_candidates, ["2.2.2.2: no <ca> block"])
        self.assertEqual(text.count("<ca>"), 1)
        self.assertIn("remote 9.9.9.9 1194 udp", text)
        self.assertNotIn("2.2.2.2", text)

    def test_build_profile_names_the_reason_when_no_candidate_is_usable(self):
        servers = [
            unusable_server(ip="174.85.114.42"),
            unusable_server(ip="2.2.2.2", tag="cert"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            with self.assertRaises(vpn_backend.VpnBackendError) as caught:
                backend.build_profile(servers, Path(tmp) / "p.ovpn")

        message = str(caught.exception)
        self.assertIn("2 candidate", message)
        self.assertIn("174.85.114.42: no OpenVPN config", message)
        self.assertIn("2.2.2.2: no <cert> block", message)
        self.assertEqual(
            backend.skipped_candidates,
            ["174.85.114.42: no OpenVPN config", "2.2.2.2: no <cert> block"],
        )

    def test_build_profile_still_rejects_mismatch_among_usable_candidates(self):
        servers = [
            unusable_server(ip="174.85.114.42"),
            vpn_server(ip="1.1.1.1"),
            vpn_server(ip="2.2.2.2", key="OTHER-KEY"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            with self.assertRaises(vpn_backend.VpnBackendError) as caught:
                backend.build_profile(servers, Path(tmp) / "p.ovpn")
        self.assertIn("<key>", str(caught.exception))
        self.assertFalse((Path(tmp) / "p.ovpn").exists())

    def test_write_credentials_is_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            path = backend.write_credentials()
            self.assertEqual(path.read_text(encoding="utf-8"), "vpn\nvpn\n")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            # A pre-existing loose file is tightened rather than trusted.
            os.chmod(str(path), 0o644)
            backend.write_credentials()
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)


class TestVpnProfileHardening(unittest.TestCase):
    """The profile/ownership directives that keep a start from self-harming."""

    def test_build_profile_pins_dns_auth_retry_and_management(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            text = backend.build_profile(
                [vpn_server()], Path(tmp) / "p.ovpn"
            ).read_text(encoding="utf-8")

        lines = text.splitlines()
        # What the relay pushes is not trusted: no pushed routes or resolvers
        # (route-nopull), no pushed IPv6/setenv/block-outside-dns, and the
        # default route is ours.  The helper re-asserts the same lines.
        for directive in vpn_backend.HARDENING_DIRECTIVES:
            self.assertIn(directive, lines, directive)
        self.assertIn('pull-filter ignore "dhcp-option"', lines)
        self.assertIn("route-nopull", lines)
        self.assertIn("redirect-gateway def1", lines)
        self.assertIn("dns-updown disable", text)
        self.assertIn("auth-retry nointeract", text)
        self.assertIn("connect-timeout 5", text)
        self.assertNotIn("connect-timeout 10", text)
        # Nothing is routed outside the tunnel any more: DNS resolves inside it.
        self.assertNotIn("net_gateway", text)
        for server in ("1.0.0.1", "8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"):
            self.assertNotIn(f"route {server}", text)
        self.assertNotIn("pull-filter accept", text)
        self.assertIn("tun-mtu 1400", text)
        self.assertIn("mssfix 1400", text)
        # Each relay is tried once, so an AUTH_FAILED server cannot trap the
        # client in a restart loop while the later remotes sit unused.
        self.assertIn("\nconnect-retry-max 1\n", "\n" + text)
        self.assertIn(f"management {backend.socket_file} unix", text)
        # The hardening must not drop any directive the merge already carried.
        for directive in ("client", "dev tun", "persist-tun", "ping-restart 60"):
            self.assertIn(f"\n{directive}\n", "\n" + text)

    def test_build_profile_skips_a_relay_whose_metadata_would_inject_directives(self):
        """Provider ``ip``/``hostname`` are written into the profile after the
        sanitizer ran, so they must be an address or a DNS name and nothing
        more.  A newline in either would otherwise add root-executed directives."""
        evil_host = "relay.example\nscript-security 2\nup /tmp/x"
        evil_ip = "1.2.3.4 1194 udp\nscript-security 2\nup /tmp/pwn.sh\n#"
        good = vpn_server(ip="9.9.9.9")
        bad_hostname = vpn_server(ip="5.5.5.5", hostname=evil_host)
        bad_ip = vpn_server(ip="7.7.7.7")
        bad_ip.ip = evil_ip
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            text = backend.build_profile(
                [bad_ip, bad_hostname, good], Path(tmp) / "p.ovpn"
            ).read_text(encoding="utf-8")
            usable = list(backend.usable_candidates)
            skipped = list(backend.skipped_candidates)
            with self.assertRaises(vpn_backend.VpnBackendError) as caught:
                backend.build_profile([bad_hostname], Path(tmp) / "q.ovpn")
            self.assertFalse((Path(tmp) / "q.ovpn").exists())

        self.assertNotIn("script-security", text)
        # Not a bare "/tmp/": on Linux the state dir (management socket and
        # credentials paths) is itself under /tmp.
        self.assertNotIn("/tmp/pwn.sh", text)
        self.assertEqual([line for line in text.splitlines() if line.startswith("up ")], [])
        self.assertNotIn("5.5.5.5", text)
        self.assertNotIn("7.7.7.7", text)
        self.assertIn("remote 9.9.9.9 1194 udp", text.splitlines())
        self.assertEqual(usable, [good])
        self.assertEqual(len(skipped), 2)
        for reason in skipped:
            self.assertIn("invalid", reason)
            # The reason is printed and persisted: the label is reduced to
            # printable ASCII (no newline, no path) and capped in length.
            self.assertNotIn("\n", reason)
            self.assertNotIn("/tmp/", reason)
            self.assertRegex(reason, r"^[\x20-\x7e]+$")
            self.assertLess(len(reason), 200)
        self.assertIn("invalid hostname", str(caught.exception))
        # A plain DNS name and an IPv6 literal are still accepted.
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            for host in ("giraffe.riseup.net", "2001:db8::1", "vpn123456789.opengw.net"):
                endpoint = backend.server_endpoint(vpn_server(ip="1.1.1.1", hostname=host))
                self.assertEqual(endpoint["hostname"], host)
            named = vpn_server(ip="1.1.1.1")
            named.ip = "giraffe.riseup.net"
            self.assertEqual(backend.server_endpoint(named)["ip"], "giraffe.riseup.net")

    def test_ownership_command_hands_back_the_management_socket(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            script = backend._ownership_command()[2]

        self.assertIn("chown", script)
        self.assertIn(str(backend.pid_file), script)
        self.assertIn(str(backend.log_file), script)
        self.assertIn(str(backend.socket_file), script)
        self.assertIn(f"[ -e {backend.socket_file} ]", script)
        # OpenVPN creates the socket world-connectable (umask 0 around bind);
        # after the chown it is made owner-only, so other local accounts
        # cannot signal or query the root OpenVPN process.
        chmod = f"/bin/chmod 600 {backend.socket_file}"
        self.assertIn(chmod, script)
        self.assertGreater(script.index(chmod), script.index("chown"))

    def test_probe_endpoint_tcp_connects_and_reports_failure(self):
        with mock.patch.object(socket, "create_connection", return_value=mock.MagicMock()) as create:
            self.assertTrue(
                vpn_backend.probe_endpoint("1.1.1.1", 1194, "tcp", timeout=0.5)
            )
        create.assert_called_once_with(("1.1.1.1", 1194), timeout=0.5)

        with mock.patch.object(
            socket, "create_connection", side_effect=OSError("connection refused")
        ):
            self.assertFalse(
                vpn_backend.probe_endpoint("1.1.1.1", 1194, "tcp", timeout=0.5)
            )

    def test_probe_endpoint_udp_sends_a_14_byte_hard_reset(self):
        fake = mock.MagicMock()
        fake.recvfrom.return_value = (b"\x38reply", ("1.1.1.1", 1194))
        with mock.patch.object(socket, "socket", return_value=fake):
            self.assertTrue(
                vpn_backend.probe_endpoint("1.1.1.1", 1194, "udp", timeout=0.5)
            )

        packet = fake.sendto.call_args.args[0]
        self.assertEqual(len(packet), 14)
        self.assertEqual(packet[0], 0x38)
        fake.settimeout.assert_called_once_with(0.5)
        fake.close.assert_called_once()

    def test_probe_endpoint_udp_timeout_and_error_are_false(self):
        for side_effect in (socket.timeout("no reply"), OSError("unreachable")):
            fake = mock.MagicMock()
            fake.recvfrom.side_effect = side_effect
            with mock.patch.object(socket, "socket", return_value=fake):
                self.assertFalse(
                    vpn_backend.probe_endpoint("1.1.1.1", 1194, "udp", timeout=0.5)
                )
            fake.close.assert_called_once()


class SeamPrivilegedRunner(FakePrivilegedRunner):
    """Fake runner that also answers the rule count ``install_commands`` ends with."""

    def __init__(self, rule_count="5\n", on_run=None) -> None:
        super().__init__(on_run=on_run)
        self.rule_count = rule_count

    def __call__(self, commands):
        completed = super().__call__(commands)
        if "wc -l" in self.calls[-1][-1][-1]:
            # ``pfctl -a com.usproxy -s rules | wc -l``: the number of rules the
            # anchor loaded, which is '' in the plain fake and '0' on a failure.
            return SimpleNamespace(returncode=0, stdout=self.rule_count, stderr="")
        return completed


class LeakProtectionHarness(unittest.TestCase):
    """Shared offline seam for the leak-protection and teardown tests.

    The seam is ``self._runner is osascript_runner``, exactly like the other
    live-only paths, so a fake runner proves the whole feature stays off in
    tests while a patched ``osascript_runner`` opens it with a recording runner
    and scripted ``system_dns``/``system_proxy`` stand-ins.  No real command,
    socket or resolver is ever touched.
    """

    SERVICE = "Wi-Fi"
    # OpenVPN splits the default route in two; the 0/1 half names the tunnel.
    NETSTAT = (
        "Routing tables\n"
        "\n"
        "Internet:\n"
        "Destination        Gateway            Flags        Netif Expire\n"
        "default            192.168.1.1        UGScg          en0\n"
        "0/1                10.8.0.7           UGSc           utun4\n"
        "127                127.0.0.1          UCS            lo0\n"
    )
    # The profile's first candidate, then the peer the socket reports.
    RELAYS = ["1.1.1.1", "203.0.113.9"]

    def _seam(self, tmp, runner, **kwargs):
        """A backend whose runner *is* ``osascript_runner``, so the seam opens.

        The launchd probe is pinned to "no job loaded" so a tunnel the
        developer happens to run never changes which stop path a test takes;
        a test that wants the job loaded patches the instance.
        """
        patched = mock.patch.object(vpn_backend, "osascript_runner", runner)
        patched.start()
        self.addCleanup(patched.stop)
        launchd = mock.patch.object(
            vpn_backend.VpnBackend, "_launchd_job_loaded", return_value=False
        )
        launchd.start()
        self.addCleanup(launchd.stop)
        return vpn_backend.VpnBackend(state_dir=tmp, runner=runner, **kwargs)

    def _patch_dns(self, *, previous=("192.168.1.1",), probe=(True, True), resolves=True):
        """Record every ``system_dns``/``system_proxy`` seam with the scripted verdicts.

        ``probe`` lists one verdict per :data:`vpn_backend.TUNNEL_DNS_SERVERS`
        entry, in order.  The candidates are probed concurrently, so each
        verdict is keyed by the resolver asked, not by call order.
        """
        verdicts = dict(zip(vpn_backend.TUNNEL_DNS_SERVERS, probe))
        patches = [
            mock.patch.object(
                vpn_backend.system_proxy,
                "get_active_service",
                return_value=self.SERVICE,
            ),
            mock.patch.object(
                vpn_backend.system_dns, "get_resolvers", return_value=list(previous)
            ),
            mock.patch.object(
                vpn_backend.system_dns,
                "probe",
                side_effect=lambda server, *args, **kwargs: verdicts[server],
            ),
            mock.patch.object(
                vpn_backend.system_dns, "set_resolvers", return_value=True
            ),
            mock.patch.object(vpn_backend.system_dns, "flush", return_value=True),
            mock.patch.object(
                vpn_backend.system_dns, "resolves", return_value=resolves
            ),
        ]
        recorded = {}
        for patch in patches:
            recorded[patch.attribute] = patch.start()
            self.addCleanup(patch.stop)
        return SimpleNamespace(**recorded)

    BOOTTIME = "{ sec = 1700000000, usec = 0 } Tue Nov 14 22:13:20 2023\n"

    def _patch_netstat(self, output=None):
        """Serve ``netstat -rn -f inet`` (and the boot time) and refuse every other subprocess."""
        text = self.NETSTAT if output is None else output

        def run(argv, **kwargs):
            command = list(argv)
            if command[:2] == ["/usr/sbin/netstat", "-rn"]:
                return SimpleNamespace(returncode=0, stdout=text, stderr="")
            if command[:2] == ["/usr/sbin/netstat", "-ibn"]:
                return SimpleNamespace(returncode=0, stdout="", stderr="")  # no counters
            if command == ["/usr/sbin/sysctl", "-n", "kern.boottime"]:
                return SimpleNamespace(returncode=0, stdout=self.BOOTTIME, stderr="")
            if command[:3] == ["ps", "-o", "etime="]:
                # The fake OpenVPN started just now, after nothing older.
                return SimpleNamespace(returncode=0, stdout="00:00\n", stderr="")
            raise AssertionError(f"unexpected subprocess call: {command}")

        patched = mock.patch.object(vpn_backend.subprocess, "run", side_effect=run)
        patched.start()
        self.addCleanup(patched.stop)


class TestVpnLeakProtection(LeakProtectionHarness):
    """DNS resolving inside the tunnel, plus the ``pf`` kill switch."""

    def test_apply_leak_protection_is_a_no_op_with_a_fake_runner(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=runner)
            dns = self._patch_dns()
            result = {"servers": [{"ip": "1.1.1.1"}]}
            backend._apply_leak_protection(result)

        self.assertEqual(runner.calls, [])
        self.assertEqual(result, {"servers": [{"ip": "1.1.1.1"}]})
        # The seam closes before anything reaches the two host modules.
        dns.get_resolvers.assert_not_called()
        dns.probe.assert_not_called()

    def test_start_records_the_in_tunnel_resolver_and_the_kill_switch(self):
        holder = {}
        runner = SeamPrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(
                tmp, runner, geo_lookup=lambda **kwargs: US_GEO, openvpn=FAKE_OPENVPN
            )
            holder["backend"] = backend
            dns = self._patch_dns(previous=["192.168.1.1", "8.8.8.8"], probe=[True, False])
            self._patch_netstat()
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    backend, "current_remote", return_value="203.0.113.9:1194"
                ):
                    result = backend.start(
                        servers=[vpn_server()], timeout=0.05, poll_interval=0.0
                    )
            anchor_text = backend.anchor_file.read_text(encoding="utf-8")
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertTrue(result["running"])
        self.assertEqual(result["dns"], "1.1.1.1")
        self.assertEqual(result["dns_previous"], ["192.168.1.1", "8.8.8.8"])
        self.assertEqual(result["service"], self.SERVICE)
        self.assertIs(result["firewall"], True)
        self.assertEqual(result["tunnel_if"], "utun4")
        # Every candidate is probed first (concurrently, so in any order) --
        # a later True outranks an earlier None -- and only the one that
        # answered is configured.
        self.assertCountEqual(
            [call.args[0] for call in dns.probe.call_args_list],
            ["1.1.1.1", "9.9.9.9"],
        )
        dns.set_resolvers.assert_called_once_with(self.SERVICE, ["1.1.1.1"])
        dns.flush.assert_called_once_with()
        dns.resolves.assert_called_once_with()
        # The anchor carries the tunnel and both relays, including the peer the
        # profile never listed, and the install batch is the last thing to run.
        self.assertEqual(
            anchor_text, vpn_backend.firewall.anchor_rules("utun4", self.RELAYS)
        )
        self.assertEqual(
            runner.calls[-1],
            vpn_backend.firewall.install_commands(
                str(backend.anchor_file), str(backend.state_dir)
            ),
        )
        self.assertIs(state["firewall"], True)
        self.assertEqual(state["dns"], "1.1.1.1")
        self.assertEqual(state["dns_previous"], ["192.168.1.1", "8.8.8.8"])

    def test_start_protects_an_already_running_tunnel_only_once(self):
        runner = SeamPrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            backend.pid_file.write_text("4242\n")
            backend.write_state(
                {
                    "dns_previous": ["192.168.1.1"],
                    "servers": [{"ip": "47.185.19.135", "port": 1194, "proto": "udp"}],
                    "server": "47.185.19.135",
                }
            )
            dns = self._patch_dns(previous=["9.9.9.9"])
            self._patch_netstat()
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend,
                    "_process_comm",
                    return_value="/opt/homebrew/sbin/openvpn",
                ):
                    with mock.patch.object(
                        backend,
                        "_verify_egress",
                        return_value={"egress": vpn_backend.EGRESS_US},
                    ):
                        result = backend.start(timeout=0.05, poll_interval=0.0)

        self.assertTrue(result["already_running"])
        self.assertFalse(result["started"])
        self.assertIs(result["firewall"], True)
        self.assertEqual(result["tunnel_if"], "utun4")
        self.assertEqual(result["dns"], "1.1.1.1")
        # The resolvers captured by the original start survive: a second pass
        # must not record our own in-tunnel resolver as the one to restore.
        self.assertEqual(result["dns_previous"], ["192.168.1.1"])
        dns.get_resolvers.assert_not_called()

    def test_a_candidate_without_a_verdict_is_tried_after_the_one_that_answered(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, killswitch=False)
            dns = self._patch_dns(probe=[None, True])
            result = {"servers": []}
            backend._apply_leak_protection(result)

        # ``None`` is "could not ask", not a refusal, so the second candidate is
        # still probed and, having answered, becomes the resolver.  Both are
        # asked at once, so only the set of calls is fixed, not their order.
        self.assertCountEqual(
            [call.args[0] for call in dns.probe.call_args_list], ["1.1.1.1", "9.9.9.9"]
        )
        self.assertEqual(result["dns"], "9.9.9.9")
        dns.set_resolvers.assert_called_once_with(self.SERVICE, ["9.9.9.9"])
        self.assertIs(result["firewall"], False)

    def test_no_resolver_answering_restores_dns_and_rolls_the_tunnel_back(self):
        holder = {}
        runner = SeamPrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(
                tmp, runner, geo_lookup=lambda **kwargs: US_GEO, openvpn=FAKE_OPENVPN
            )
            holder["backend"] = backend
            dns = self._patch_dns(
                previous=["192.168.1.1", "8.8.8.8"], probe=[False, False]
            )
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(backend, "_wait_for_exit", return_value=True):
                    result = backend.start(
                        servers=[vpn_server()], timeout=0.05, poll_interval=0.0
                    )

        self.assertFalse(result["running"])
        self.assertFalse(result["started"])
        self.assertIn("no in-tunnel resolver answered", result["error"])
        self.assertNotIn("dns", result)
        self.assertNotIn("firewall", result)
        # Nothing was ever configured, so the only write is the restore.
        self.assertEqual(
            dns.set_resolvers.call_args_list,
            [mock.call(self.SERVICE, ["192.168.1.1", "8.8.8.8"])],
        )
        dns.flush.assert_called_once_with()
        dns.resolves.assert_not_called()

    def test_a_rule_count_of_zero_fails_and_unparseable_output_does_not(self):
        for stdout, fatal in (("0\n", True), ("", False), ("no rules here\n", False)):
            with self.subTest(stdout=stdout):
                runner = SeamPrivilegedRunner(rule_count=stdout)
                with tempfile.TemporaryDirectory() as tmp:
                    backend = self._seam(tmp, runner)
                    dns = self._patch_dns()
                    self._patch_netstat()
                    result = {"servers": [{"ip": "47.185.19.135"}]}
                    with mock.patch.object(backend, "current_remote", return_value=""):
                        if fatal:
                            with self.assertRaises(
                                vpn_backend.VpnBackendError
                            ) as caught:
                                backend._apply_leak_protection(result)
                        else:
                            backend._apply_leak_protection(result)
                    remove_batch = runner.calls[-1]

                if not fatal:
                    self.assertIs(result["firewall"], True)
                    continue
                self.assertIn("no rules", str(caught.exception))
                # A half-installed anchor is taken back out, and the resolvers
                # go back with it, before the caller ever sees the error.
                self.assertEqual(
                    remove_batch, vpn_backend.firewall.remove_commands(str(tmp))
                )
                self.assertEqual(
                    dns.set_resolvers.call_args_list[-1],
                    mock.call(self.SERVICE, ["192.168.1.1"]),
                )
                # Recorded as off, not left unset: the removal flushed the whole
                # anchor, so a rollback must not re-arm a dead tunnel's leftover.
                self.assertIs(result["firewall"], False)

    def test_killswitch_off_resolves_in_tunnel_without_the_firewall(self):
        holder = {}
        runner = SeamPrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(
                tmp,
                runner,
                geo_lookup=lambda **kwargs: US_GEO,
                openvpn=FAKE_OPENVPN,
                killswitch=False,
            )
            holder["backend"] = backend
            self._patch_dns()
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                result = backend.start(
                    servers=[vpn_server()], timeout=0.05, poll_interval=0.0
                )
            anchor_written = backend.anchor_file.exists()

        self.assertTrue(result["running"])
        self.assertEqual(result["dns"], "1.1.1.1")
        self.assertIs(result["firewall"], False)
        self.assertFalse(anchor_written)
        # Only the launch batch ran: no anchor, no pfctl.
        self.assertEqual(len(runner.calls), 1)
        self.assertNotIn("pfctl", json.dumps(runner.calls))

    def test_tunnel_interface_reads_the_default_route_or_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            completed = SimpleNamespace(returncode=0, stdout=self.NETSTAT, stderr="")
            with mock.patch.object(
                vpn_backend.subprocess, "run", return_value=completed
            ) as run:
                self.assertEqual(backend._tunnel_interface(), "utun4")
            self.assertEqual(
                run.call_args.args[0], ["/usr/sbin/netstat", "-rn", "-f", "inet"]
            )
            self.assertFalse(run.call_args.kwargs["check"])

            # A default route on a real interface, and a netstat that cannot run
            # at all, both mean "no tunnel": the caller must not guess a device.
            for output in ("", "Destination Gateway Flags Netif\n0/1 10.8.0.7 UGSc en0\n"):
                self._patch_netstat(output=output)
                self.assertEqual(backend._tunnel_interface(), "")
            with mock.patch.object(
                vpn_backend.subprocess, "run", side_effect=OSError("no netstat")
            ):
                self.assertEqual(backend._tunnel_interface(), "")

    def test_relay_ips_keep_order_and_drop_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            result = {
                "servers": [{"ip": "1.1.1.1"}, {"ip": "2.2.2.2"}, "junk", {"ip": "1.1.1.1"}]
            }
            with mock.patch.object(
                backend, "current_remote", return_value="2.2.2.2:1194"
            ):
                self.assertEqual(backend._relay_ips(result), ["1.1.1.1", "2.2.2.2"])
            with mock.patch.object(backend, "current_remote", return_value=""):
                self.assertEqual(backend._relay_ips({}), [])
                self.assertEqual(backend._relay_ips({"servers": []}), [])

    def test_a_failed_resolver_change_is_not_recorded_as_success(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, killswitch=False)
            dns = self._patch_dns()
            # ``networksetup`` refused the first resolver (it needs admin rights
            # in some configurations) and took the second.
            dns.set_resolvers.side_effect = lambda service, servers: servers == [
                "9.9.9.9"
            ]
            result = {"servers": []}
            backend._apply_leak_protection(result)

        self.assertEqual(result["dns"], "9.9.9.9")
        self.assertEqual(
            dns.set_resolvers.call_args_list,
            [
                mock.call(self.SERVICE, ["1.1.1.1"]),
                mock.call(self.SERVICE, ["9.9.9.9"]),
            ],
        )
        # ``resolves`` only confirms a set that succeeded; asking it after a
        # refused set would "confirm" the old resolver, because the kill-switch
        # rules keep the LAN reachable.
        dns.resolves.assert_called_once_with()
        dns.flush.assert_called_once_with()
        self.assertIs(result["firewall"], False)

    def test_a_resolver_that_never_sets_rolls_the_tunnel_back(self):
        holder = {}
        runner = SeamPrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(
                tmp, runner, geo_lookup=lambda **kwargs: US_GEO, openvpn=FAKE_OPENVPN
            )
            holder["backend"] = backend
            dns = self._patch_dns(previous=["192.168.1.1", "8.8.8.8"])
            dns.set_resolvers.return_value = False
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(backend, "_wait_for_exit", return_value=True):
                    result = backend.start(
                        servers=[vpn_server()], timeout=0.05, poll_interval=0.0
                    )

        self.assertFalse(result["running"])
        self.assertFalse(result["started"])
        # The error names the service, so the user knows where to look.
        self.assertIn(self.SERVICE, result["error"])
        self.assertNotIn("dns", result)
        self.assertNotIn("firewall", result)
        # Both candidates were tried, the previous resolvers were put back, and
        # the tunnel was rolled back with its launchd job.
        self.assertEqual(
            [call.args[1] for call in dns.set_resolvers.call_args_list],
            [["1.1.1.1"], ["9.9.9.9"], ["192.168.1.1", "8.8.8.8"]],
        )
        self.assertEqual(len(runner.calls), 2)
        self.assertIn("/bin/launchctl remove", runner.calls[-1][0][2])

    def test_a_failed_cleanup_keeps_the_anchor_armed(self):
        class FailingRemoveRunner(SeamPrivilegedRunner):
            """Refuses every batch that would take the anchor off."""

            def __call__(self, commands):
                completed = super().__call__(commands)
                if any("-F rules" in command[-1] for command in self.calls[-1]):
                    return SimpleNamespace(returncode=1, stdout="", stderr="")
                return completed

        runner = FailingRemoveRunner(rule_count="0\n")
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner)
            self._patch_dns()
            self._patch_netstat()
            result = {"servers": [{"ip": "47.185.19.135"}]}
            with mock.patch.object(backend, "current_remote", return_value=""):
                with self.assertRaises(vpn_backend.VpnBackendError):
                    backend._apply_leak_protection(result)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))
            teardown = backend._leak_teardown_commands(state)
            status = vpn_backend.VpnBackend(state_dir=tmp, runner=runner).status(
                check_egress=False
            )

        # The cleanup prompt failed, so the anchor may still be loaded: the
        # result and the persisted state record a PENDING cleanup, never a
        # verified kill switch, so the next `vpn stop` retries the removal
        # while `status` reports the switch as unknown rather than ON.
        self.assertNotIn("firewall", result)
        self.assertIs(result["firewall_cleanup_pending"], True)
        self.assertEqual(result["tunnel_if"], "utun4")
        self.assertNotIn("dns", result)
        self.assertNotIn("firewall", state)
        self.assertIs(state["firewall_cleanup_pending"], True)
        self.assertEqual(state["tunnel_if"], "utun4")
        self.assertEqual(state["service"], self.SERVICE)
        self.assertEqual(teardown, vpn_backend.firewall.remove_commands(str(tmp)))
        self.assertNotIn("firewall", status)
        self.assertIs(status["firewall_cleanup_pending"], True)
        self.assertEqual(status["warning"], vpn_backend.KILLSWITCH_UNKNOWN)

    def test_a_cancelled_install_prompt_loads_nothing_and_records_nothing(self):
        """Regression: a cancelled install used to trigger a removal prompt and,
        when that was cancelled too, record ``firewall: True`` for an anchor
        that was never loaded."""

        class CancelInstallRunner(SeamPrivilegedRunner):
            def __call__(self, commands):
                completed = super().__call__(commands)
                if any("pf.anchors" in command[-1] for command in self.calls[-1]):
                    return SimpleNamespace(
                        returncode=-128, stdout="", stderr="User canceled. (-128)"
                    )
                return completed

        runner = CancelInstallRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner)
            dns = self._patch_dns()
            self._patch_netstat()
            result = {"servers": [{"ip": "47.185.19.135"}]}
            with mock.patch.object(backend, "current_remote", return_value=""):
                with self.assertRaises(vpn_backend.VpnBackendError) as caught:
                    backend._apply_leak_protection(result)
            state_written = backend.state_file.exists()

        self.assertIn("User canceled", str(caught.exception))
        # Nothing ran, so nothing is removed: one install batch, no "-F rules".
        self.assertEqual(len(runner.calls), 1)
        self.assertNotIn("-F rules", json.dumps(runner.calls))
        self.assertNotIn("firewall", result)
        self.assertNotIn("firewall_cleanup_pending", result)
        self.assertFalse(state_written)
        # The resolvers go back, since the install never happened.
        self.assertEqual(
            dns.set_resolvers.call_args_list[-1], mock.call(self.SERVICE, ["192.168.1.1"])
        )

    def test_a_reconnect_keeps_the_kill_switch_until_a_user_stop(self):
        """A reconnect (``rotate``/switch/``vpn watch``) must never open the host.

        The anchor the dropped tunnel left loaded is widened for the new
        relays IN the launch batch, the failed attempt's rollback leaves it
        (and the in-tunnel resolvers) in force with a clear warning, and only
        the user's own ``vpn stop`` removes it.
        """
        holder = {}

        def on_run(batch):
            if any("launchctl submit" in " ".join(command) for command in batch):
                holder["backend"].pid_file.write_text("4242\n")

        runner = SeamPrivilegedRunner(on_run=on_run)
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(
                tmp, runner, geo_lookup=lambda **kwargs: DE_GEO, openvpn=FAKE_OPENVPN
            )
            holder["backend"] = backend
            # What a reconnect's stop leaves behind: down, kill switch kept.
            backend.write_state(
                {
                    "running": False,
                    "stop_reason": "lost",
                    "firewall": True,
                    "tunnel_if": "utun4",
                    "dns": "1.1.1.1",
                    "service": self.SERVICE,
                    "dns_previous": ["192.168.1.1"],
                    "servers": [{"ip": "203.0.113.9", "port": 1194, "proto": "udp"}],
                    "server": "203.0.113.9",
                }
            )
            dns = self._patch_dns()
            self._patch_netstat()
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(backend, "_wait_for_exit", return_value=True):
                    with mock.patch.object(backend, "current_remote", return_value=""):
                        result = backend.start(
                            servers=[vpn_server()], timeout=0.05, poll_interval=0.0
                        )
            anchor_text = backend.anchor_file.read_text(encoding="utf-8")
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))
            launch_batch, rollback_batch = runner.calls
            resolver_writes_before_stop = list(dns.set_resolvers.call_args_list)

            # Now the user's own stop: the anchor comes off and the resolvers
            # go back.
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=False):
                backend.stop(timeout=0.0)
            after_stop = json.loads(backend.state_file.read_text(encoding="utf-8"))

        # The launch batch first widens the kept anchor for old + new relays
        # on the kept interface, then hands OpenVPN to launchd.
        install = vpn_backend.firewall.install_commands(
            str(backend.anchor_file), str(backend.state_dir)
        )
        self.assertEqual(launch_batch[: len(install)], install)
        self.assertIn("launchctl submit", " ".join(launch_batch[len(install) + 1]))
        self.assertEqual(
            anchor_text,
            vpn_backend.firewall.anchor_rules("utun4", ["203.0.113.9", "1.1.1.1"]),
        )
        # Wrong egress: the tunnel is rolled back but the kill switch is NOT.
        self.assertFalse(result["running"])
        self.assertIn("DE", result["error"])
        self.assertNotIn("-F rules", json.dumps(rollback_batch))
        self.assertIn("/bin/launchctl remove", rollback_batch[0][2])
        self.assertIs(result["firewall"], True)
        self.assertEqual(result["dns"], "1.1.1.1")
        self.assertEqual(result["dns_previous"], ["192.168.1.1"])
        self.assertEqual(result["warning"], vpn_backend.KILLSWITCH_ARMED_DOWN)
        self.assertIs(state["firewall"], True)
        self.assertEqual(state["dns_previous"], ["192.168.1.1"])
        # The resolvers were never put back to the ISP's and never re-captured
        # as "previous" while pointing in-tunnel.
        self.assertEqual(resolver_writes_before_stop, [])
        dns.get_resolvers.assert_not_called()
        # The user's stop is the one path that removes the anchor and restores
        # the resolvers the ORIGINAL start saved.
        self.assertIn("-F rules", json.dumps(runner.calls[-1]))
        dns.set_resolvers.assert_called_once_with(self.SERVICE, ["192.168.1.1"])
        for key in ("firewall", "dns", "dns_previous", "tunnel_if", "service"):
            self.assertNotIn(key, after_stop)
        self.assertNotIn("warning", after_stop)

    def test_a_cancelled_rollback_stop_records_the_unprotected_running_tunnel(self):
        """Every admin prompt after the launch is cancelled (install, stop).

        Regression: the state used to claim ``running: True, firewall: True``
        for an anchor that was never loaded; now it says the tunnel is still
        up, the kill switch is OFF, and names the reason.
        """
        holder = {}

        def on_run(batch):
            if any("launchctl submit" in " ".join(command) for command in batch):
                holder["backend"].pid_file.write_text("4242\n")

        class CancelAfterLaunchRunner(SeamPrivilegedRunner):
            def __call__(self, commands):
                completed = super().__call__(commands)
                if any("launchctl submit" in " ".join(command) for command in self.calls[-1]):
                    return completed
                return SimpleNamespace(
                    returncode=-128, stdout="", stderr="User canceled. (-128)"
                )

        runner = CancelAfterLaunchRunner(on_run=on_run)
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(
                tmp, runner, geo_lookup=lambda **kwargs: US_GEO, openvpn=FAKE_OPENVPN
            )
            holder["backend"] = backend
            self._patch_dns()
            self._patch_netstat()
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(backend, "current_remote", return_value=""):
                    with self.assertRaises(vpn_backend.VpnBackendError) as caught:
                        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
                state = json.loads(backend.state_file.read_text(encoding="utf-8"))
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value=FAKE_OPENVPN
                ):
                    status = backend.status(check_egress=False)

        self.assertIn("stopping OpenVPN", str(caught.exception))
        # launch, install (cancelled), stop (cancelled): no removal prompt for
        # an anchor that was never loaded.
        self.assertEqual(len(runner.calls), 3)
        self.assertNotIn("-F rules", json.dumps(runner.calls))
        self.assertTrue(state["running"])
        self.assertEqual(state["pid"], 4242)
        self.assertIs(state["firewall"], False)
        self.assertNotIn("dns", state)
        self.assertEqual(state["warning"], vpn_backend.ROLLBACK_INCOMPLETE)
        self.assertTrue(status["running"])
        self.assertIs(status["firewall"], False)

    def test_no_killswitch_start_removes_a_kept_anchor_before_dialing(self):
        runner = SeamPrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN, killswitch=False)
            backend.write_state(
                {
                    "running": False,
                    "firewall": True,
                    "tunnel_if": "utun4",
                    "dns": "1.1.1.1",
                    "service": self.SERVICE,
                    "dns_previous": ["192.168.1.1"],
                }
            )
            dns = self._patch_dns()
            # The dial itself is not the point here; stop before it.
            with mock.patch.object(
                backend, "_launch_and_verify", side_effect=vpn_backend.VpnBackendError("halt")
            ):
                with self.assertRaises(vpn_backend.VpnBackendError):
                    backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        # The user asked for no kill switch, so the kept one comes off first
        # and the resolvers go back, before any tunnel it would block is dialed.
        self.assertEqual(
            runner.calls[0][:1], vpn_backend.firewall.remove_commands(str(tmp))
        )
        dns.set_resolvers.assert_called_once_with(self.SERVICE, ["192.168.1.1"])
        for key in ("firewall", "dns", "dns_previous", "tunnel_if", "service"):
            self.assertNotIn(key, state)

    # A tunnel that died without ``stop()``: its anchor and keys stay behind,
    # and the resolvers still point at the dead tunnel's in-tunnel resolver.
    CRASHED_ARMED = {
        "running": True,
        "pid": 4242,
        "server": "47.185.19.135",
        "egress": vpn_backend.EGRESS_US,
        "firewall": True,
        "service": "Wi-Fi",
        "dns": "1.1.1.1",
        "tunnel_if": "utun3",
        "dns_previous": ["192.168.1.1"],
    }

    def _restart_after_a_drop(self, tmp, rule_count):
        holder = {}
        runner = SeamPrivilegedRunner(
            rule_count=rule_count,
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n"),
        )
        backend = self._seam(
            tmp, runner, geo_lookup=lambda **kwargs: US_GEO, openvpn=FAKE_OPENVPN
        )
        holder["backend"] = backend
        backend.write_state(dict(self.CRASHED_ARMED))
        dns = self._patch_dns(previous=["1.1.1.1"])
        self._patch_netstat()
        with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
            with mock.patch.object(backend, "_wait_for_exit", return_value=True):
                with mock.patch.object(
                    backend, "current_remote", return_value="203.0.113.9:1194"
                ):
                    result = backend.start(
                        servers=[vpn_server()], timeout=0.05, poll_interval=0.0
                    )
        return backend, runner, dns, result

    def test_a_restart_whose_own_kill_switch_failed_does_not_rearm_the_leftover(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend, runner, dns, result = self._restart_after_a_drop(tmp, "0\n")
            state = backend.read_state()
            remove = vpn_backend.firewall.remove_commands(str(tmp))

        self.assertFalse(result["running"])
        self.assertIn("no rules", result["error"])
        # The cleanup flushed the shared anchor, the dead tunnel's rules with
        # it, so nothing is armed and the state must not claim otherwise.
        self.assertIn(remove, runner.calls)
        self.assertNotIn("firewall", state)
        self.assertNotIn("tunnel_if", state)
        self.assertEqual(state["stop_reason"], "rollback")
        # The user's own resolvers came back, not the dead tunnel's.
        dns.get_resolvers.assert_not_called()
        self.assertEqual(
            dns.set_resolvers.call_args_list[-1],
            mock.call(self.SERVICE, ["192.168.1.1"]),
        )

    def test_a_restart_after_a_drop_keeps_the_original_resolvers(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend, _runner, dns, result = self._restart_after_a_drop(tmp, "5\n")
            state = backend.read_state()

        self.assertTrue(result["running"])
        self.assertIs(state["firewall"], True)
        self.assertEqual(state["tunnel_if"], "utun4")
        # The live capture is skipped: the dead tunnel's 1.1.1.1 is not the
        # user's resolver, and the next stop must restore the original.
        dns.get_resolvers.assert_not_called()
        self.assertEqual(state["dns_previous"], ["192.168.1.1"])

    def test_a_parse_error_is_quoted_in_the_failure_message(self):
        # ``pfctl -f`` writes the syntax error to stderr, which the install
        # script now folds into stdout ahead of the ``wc -l`` count; the error
        # must reach the user instead of being reduced to a bare ``0``.
        runner = SeamPrivilegedRunner(
            rule_count="/etc/pf.anchors/com.usproxy:5: syntax error\n0\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner)
            self._patch_dns()
            self._patch_netstat()
            result = {"servers": [{"ip": "47.185.19.135"}]}
            with mock.patch.object(backend, "current_remote", return_value=""):
                with self.assertRaises(vpn_backend.VpnBackendError) as caught:
                    backend._apply_leak_protection(result)

        message = str(caught.exception)
        self.assertIn("loaded no rules", message)
        self.assertIn("syntax error", message)


class TestVpnLeakTeardown(LeakProtectionHarness):
    """Stopping a protected tunnel always takes the kill switch off.

    Every return path of ``stop`` and of ``_rollback`` has to leave the host
    able to reach the internet, so each one is checked for the teardown batch it
    runs, for the resolver restore that follows it, and for the state it leaves
    behind: a failed teardown must stay armed for a retry, a completed one must
    not leave a stale kill switch on record.
    """

    LEAK_KEYS = ("firewall", "dns", "tunnel_if", "service", "dns_previous")

    def _armed_state(self, **overrides):
        """The state ``start`` records once the anchor is loaded."""
        state = {
            "started": True,
            "running": True,
            "pid": 4242,
            "firewall": True,
            "dns": "1.1.1.1",
            "service": self.SERVICE,
            "dns_previous": ["192.168.1.1"],
            "tunnel_if": "utun4",
        }
        state.update(overrides)
        return state

    def _listen_on_the_management_socket(self, backend):
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(str(backend.socket_file))
        listener.listen(1)
        return listener

    def test_stop_of_an_armed_tunnel_skips_the_socket_and_needs_one_batch(self):
        runner = SeamPrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            backend.pid_file.write_text("4242\n")
            backend.write_state(self._armed_state())
            dns = self._patch_dns()
            listener = self._listen_on_the_management_socket(backend)
            listener.setblocking(False)
            # No interface counters (a runner without utun4, like CI) must not
            # send the stop to manage.sock for the management counters either.
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True), mock.patch.object(
                backend, "_interface_session_bytes", return_value=(0, 0)
            ):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"
                ):
                    with mock.patch.object(backend, "_respawned_pid") as respawn:
                        started = time.monotonic()
                        stopped = backend.stop(timeout=0.0)
                        elapsed = time.monotonic() - started
            # The kill switch needs the administrator batch anyway, so the
            # socket stop (and its wait for a launchd respawn) is skipped.
            with self.assertRaises(BlockingIOError):
                listener.accept()
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))
            expected_dns = backend._dns_restore_commands(self._armed_state())

        self.assertTrue(stopped)
        respawn.assert_not_called()
        self.assertLess(elapsed, 2.0)
        self.assertEqual(len(runner.calls), 1)
        remove, kill, rules, dns_step, flush = runner.calls[0]
        self.assertIn(f"/bin/launchctl remove {vpn_backend.LAUNCHD_LABEL}", remove[2])
        self.assertIn("/bin/kill -TERM 4242", kill[2])
        self.assertEqual(rules, vpn_backend.firewall.remove_commands(str(tmp))[0])
        self.assertEqual([dns_step], expected_dns)
        self.assertIn("/usr/sbin/networksetup -setdnsservers Wi-Fi 192.168.1.1", dns_step[2])
        self.assertIn("/usr/bin/dscacheutil -flushcache", flush[2])
        # The fake batch printed no restore marker, so the resolvers are
        # repointed once more without root, after the batch.
        dns.set_resolvers.assert_called_once_with(self.SERVICE, ["192.168.1.1"])
        self.assertFalse(state["running"])
        self.assertFalse(state["started"])
        for key in self.LEAK_KEYS:
            self.assertNotIn(key, state)

    def test_a_resolver_restore_inside_the_batch_needs_no_second_call(self):
        class RestoringRunner(SeamPrivilegedRunner):
            def __call__(self, commands):
                completed = super().__call__(commands)
                if any("-setdnsservers" in " ".join(step) for step in commands):
                    return SimpleNamespace(
                        returncode=0,
                        stdout=f"{vpn_backend.DNS_RESTORED_MARKER}\n",
                        stderr="",
                    )
                return completed

        runner = RestoringRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            backend.pid_file.write_text("4242\n")
            backend.write_state(self._armed_state())
            dns = self._patch_dns()
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"
                ):
                    stopped = backend.stop(timeout=0.0)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertTrue(stopped)
        self.assertEqual(len(runner.calls), 1)
        dns.set_resolvers.assert_not_called()
        dns.flush.assert_not_called()
        for key in self.LEAK_KEYS:
            self.assertNotIn(key, state)

    def test_a_dns_restore_step_is_never_built_from_a_bad_resolver(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, SeamPrivilegedRunner(), openvpn=FAKE_OPENVPN)
            hostile = self._armed_state(dns_previous=["1.1.1.1; rm -rf /"])
            cleared = self._armed_state(dns_previous=[])
            self.assertEqual(backend._dns_restore_commands(hostile), [])
            (step,) = backend._dns_restore_commands(cleared)
            self.assertIn("-setdnsservers Wi-Fi Empty", step[2])
            self.assertEqual(backend._dns_restore_commands({"service": "Wi-Fi"}), [])

    def test_stop_without_a_pid_removes_the_kill_switch(self):
        runner = SeamPrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            backend.write_state(self._armed_state(pid=None))
            dns = self._patch_dns()
            expected_batch = [
                *vpn_backend.firewall.remove_commands(str(tmp)),
                *backend._dns_restore_commands(self._armed_state()),
                backend._flush_dns_command(),
            ]
            self.assertEqual(len(expected_batch), 3)
            stopped = backend.stop(timeout=0.0)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertFalse(stopped)
        self.assertEqual(runner.calls, [expected_batch])
        dns.set_resolvers.assert_called_once_with(self.SERVICE, ["192.168.1.1"])
        self.assertFalse(state["running"])
        for key in self.LEAK_KEYS:
            self.assertNotIn(key, state)

    def test_stop_of_a_pid_that_is_not_openvpn_still_removes_the_kill_switch(self):
        runner = SeamPrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            backend.pid_file.write_text("4242\n")
            backend.write_state(self._armed_state())
            dns = self._patch_dns()
            expected_batch = [
                *vpn_backend.firewall.remove_commands(str(tmp)),
                *backend._dns_restore_commands(self._armed_state()),
                backend._flush_dns_command(),
            ]
            self.assertEqual(len(expected_batch), 3)
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/usr/bin/python3"
                ):
                    with self.assertRaises(vpn_backend.VpnBackendError) as caught:
                        backend.stop(timeout=0.0)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertIn("does not look like OpenVPN", str(caught.exception))
        self.assertEqual(runner.calls, [expected_batch])
        self.assertIn("pfctl", expected_batch[0][2])
        dns.set_resolvers.assert_called_once_with(self.SERVICE, ["192.168.1.1"])
        # Nothing was recorded as stopped, so the state stays armed and the
        # next `vpn stop` retries instead of leaving the rules loaded forever.
        self.assertIs(state["firewall"], True)
        self.assertEqual(state["dns"], "1.1.1.1")
        self.assertEqual(state["service"], self.SERVICE)

    def test_stop_on_the_respawn_path_tears_down_in_the_same_batch(self):
        order = []
        runner = SeamPrivilegedRunner(on_run=lambda batch: order.append("teardown"))
        with tempfile.TemporaryDirectory() as tmp:
            # No kill switch, so the socket stop is tried first; OpenVPN is
            # still there afterwards (a respawn, or a SIGTERM it ignored), so
            # the one privileged batch finishes the job.
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            backend.pid_file.write_text("4242\n")
            backend.write_state(self._armed_state(firewall=False))
            dns = self._patch_dns()
            dns.set_resolvers.side_effect = (
                lambda *args, **kwargs: order.append("resolvers") or True
            )
            listener = self._listen_on_the_management_socket(backend)
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend,
                    "_process_comm",
                    return_value="/opt/homebrew/sbin/openvpn",
                ):
                    stopped = backend.stop(timeout=0.0)
            accepted, _ = listener.accept()
            accepted.close()
            teardown = vpn_backend.firewall.remove_commands(str(tmp))[0]
            batch = runner.calls[0]
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertTrue(stopped)
        # One prompt: the job removal, the kill, the resolver restore and the
        # flush all travel in a single batch, in that order.
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(len(batch), 4)
        self.assertNotIn(teardown, batch)
        remove, kill, dns_step, flush = batch
        self.assertEqual(remove[:2], ["/bin/sh", "-c"])
        self.assertIn(f"/bin/launchctl remove {vpn_backend.LAUNCHD_LABEL}", remove[2])
        self.assertTrue(remove[2].endswith("exit 0"))
        self.assertIn("/bin/kill -TERM 4242", kill[2])
        self.assertIn("-setdnsservers Wi-Fi 192.168.1.1", dns_step[2])
        self.assertIn("/usr/bin/dscacheutil -flushcache", flush[2])
        self.assertIn("mDNSResponder", flush[2])
        # The resolvers are repointed only after the batch that took the rules
        # off, so DNS never moves while the tunnel routes are still in place.
        self.assertLess(order.index("teardown"), order.index("resolvers"))
        for key in self.LEAK_KEYS:
            self.assertNotIn(key, state)

    def test_rollback_removes_the_kill_switch_and_restores_the_resolvers(self):
        runner = SeamPrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            backend.pid_file.write_text("4242\n")
            dns = self._patch_dns()
            with mock.patch.object(
                vpn_backend.VpnBackend, "_wait_for_exit", return_value=True
            ):
                result = backend._rollback(
                    {
                        "started": True,
                        "running": True,
                        "pid": 4242,
                        "servers": [{"ip": "1.1.1.1"}],
                        "server": "1.1.1.1",
                        "firewall": True,
                        "dns": "1.1.1.1",
                        "service": self.SERVICE,
                        "dns_previous": ["192.168.1.1"],
                    },
                    "DE rollback: egress is not US",
                )
            teardown = vpn_backend.firewall.remove_commands(str(tmp))[0]
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertEqual(len(runner.calls), 1)
        self.assertIn(teardown, runner.calls[0])
        dns.set_resolvers.assert_called_once_with(self.SERVICE, ["192.168.1.1"])
        self.assertEqual(result["bad_servers"], ["1.1.1.1"])
        self.assertIn("DE rollback", result["error"])
        # A rolled-back tunnel claims no protection, on the result or on disk.
        for key in self.LEAK_KEYS:
            self.assertNotIn(key, result)
            self.assertNotIn(key, state)

    def test_record_stop_drops_every_leak_key_and_keeps_bad_servers(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=busy_runner)
            backend.write_state(self._armed_state(bad_servers=["1.1.1.1"]))
            backend._record_stop()
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertFalse(state["running"])
        self.assertFalse(state["started"])
        self.assertIsNone(state["pid"])
        self.assertEqual(state["bad_servers"], ["1.1.1.1"])
        for key in self.LEAK_KEYS:
            self.assertNotIn(key, state)

    def test_status_reports_the_kill_switch_only_while_it_is_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=busy_runner, geo_lookup=lambda **kwargs: US_GEO
            )
            backend.pid_file.write_text("4242\n")
            backend.write_state(self._armed_state())
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend,
                    "_process_comm",
                    return_value="/opt/homebrew/sbin/openvpn",
                ):
                    running = backend.status(check_egress=False)
            backend._record_stop()
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend,
                    "_process_comm",
                    return_value="/opt/homebrew/sbin/openvpn",
                ):
                    stopped = backend.status(check_egress=False)

        self.assertTrue(running["running"])
        self.assertIs(running["firewall"], True)
        self.assertEqual(running["dns"], "1.1.1.1")
        self.assertEqual(running["tunnel_if"], "utun4")
        for key in self.LEAK_KEYS:
            self.assertNotIn(key, stopped)

    def test_stop_without_leak_protection_makes_no_privileged_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            # ``busy_runner`` raises on any call, so this also proves that a
            # tunnel started before the kill switch existed stays prompt-free.
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=busy_runner)
            backend.pid_file.write_text("4242\n")
            listener = self._listen_on_the_management_socket(backend)
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                stopped = backend.stop(timeout=0.0)
            accepted, _ = listener.accept()
            accepted.close()
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertTrue(stopped)
        self.assertFalse(state["running"])
        for key in self.LEAK_KEYS:
            self.assertNotIn(key, state)

    def test_stop_of_a_no_killswitch_tunnel_only_restores_dns(self):
        runner = SeamPrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            # ``--no-killswitch`` still repointed the resolvers, so the restore
            # must happen, but no anchor was ever loaded to remove.
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN, killswitch=False)
            backend.write_state(
                {
                    "started": True,
                    "running": True,
                    "pid": None,
                    "firewall": False,
                    "dns": "1.1.1.1",
                    "service": self.SERVICE,
                    "dns_previous": ["192.168.1.1"],
                }
            )
            dns = self._patch_dns()
            stopped = backend.stop(timeout=0.0)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertFalse(stopped)
        self.assertEqual(runner.calls, [])
        dns.set_resolvers.assert_called_once_with(self.SERVICE, ["192.168.1.1"])
        dns.flush.assert_called_once_with()
        for key in self.LEAK_KEYS:
            self.assertNotIn(key, state)

    def test_a_corrupt_state_file_still_removes_the_kill_switch(self):
        runner = SeamPrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            # A torn write: no ``firewall`` key can be read, but a load may well
            # be in force.  The teardown has to run anyway.
            backend.state_file.write_text("{not json", encoding="utf-8")
            self._patch_dns()
            expected_batch = [
                *vpn_backend.firewall.remove_commands(str(tmp)),
                backend._flush_dns_command(),
            ]
            stopped = backend.stop(timeout=0.0)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertFalse(stopped)
        self.assertEqual(runner.calls, [expected_batch])
        self.assertIn("pfctl", expected_batch[0][2])
        # The stop rewrites a valid state, so the next command can read it.
        self.assertFalse(state["running"])
        self.assertNotIn("firewall", state)

    def test_a_failed_resolver_restore_warns_and_still_stops(self):
        runner = SeamPrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            backend.write_state(self._armed_state(pid=None))
            dns = self._patch_dns()
            dns.set_resolvers.return_value = False
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                stopped = backend.stop(timeout=0.0)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertFalse(stopped)
        message = stderr.getvalue()
        self.assertIn(
            f"could not restore the previous DNS resolvers on {self.SERVICE}", message
        )
        self.assertIn("System Settings", message)
        dns.set_resolvers.assert_called_once_with(self.SERVICE, ["192.168.1.1"])
        self.assertFalse(state["running"])


class TestVpnEgress(unittest.TestCase):
    def test_verify_egress_returns_us_and_not_us(self):
        calls = []

        def us_lookup(**kwargs):
            calls.append(kwargs)
            return US_GEO

        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, geo_lookup=us_lookup)
            us = backend._verify_egress(0.0)
            self.assertEqual(us["egress"], vpn_backend.EGRESS_US)
            self.assertEqual(us["ip"], US_GEO.ip)
            self.assertEqual(us["city"], "Fort Worth")
            self.assertEqual(calls, [{"use_cache": False}])

            not_us = vpn_backend.VpnBackend(
                state_dir=tmp, geo_lookup=lambda **kwargs: DE_GEO
            )._verify_egress(0.0)
            self.assertEqual(not_us["egress"], vpn_backend.EGRESS_NOT_US)
            self.assertEqual(not_us["country_code"], "DE")

    def test_verify_egress_reports_a_failed_lookup(self):
        def failing(**kwargs):
            raise geo.GeoLookupError("no route to host")

        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, geo_lookup=failing)
            verdict = backend._verify_egress(0.0)
        self.assertEqual(verdict["egress"], vpn_backend.EGRESS_UNKNOWN)
        self.assertIn("no route to host", verdict["error"])

    def test_egress_lookup_ignores_the_proxy_environment(self):
        seen = {}

        def lookup(**kwargs):
            seen.update(
                {name: os.environ.get(name) for name in vpn_backend.PROXY_ENVIRONMENT_VARIABLES}
            )
            seen["proxies"] = urllib.request.getproxies()
            return US_GEO

        before = os.environ.get("HTTPS_PROXY")
        original_getproxies = urllib.request.getproxies
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, geo_lookup=lookup)
            with mock.patch.dict(
                os.environ,
                {"HTTPS_PROXY": "http://127.0.0.1:9", "ALL_PROXY": "socks5://127.0.0.1:9"},
            ):
                backend._verify_egress(0.0)
                self.assertEqual(os.environ["HTTPS_PROXY"], "http://127.0.0.1:9")

        for name in vpn_backend.PROXY_ENVIRONMENT_VARIABLES:
            self.assertIsNone(seen[name], f"{name} leaked into the egress lookup")
        self.assertEqual(seen["proxies"], {})
        self.assertEqual(os.environ.get("HTTPS_PROXY"), before)
        self.assertIs(urllib.request.getproxies, original_getproxies)

    def test_egress_probe_runs_first_and_skips_the_geo_providers(self):
        lookups = []

        def unused_lookup(**kwargs):  # pragma: no cover - must not be reached
            lookups.append(kwargs)
            return DE_GEO

        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                geo_lookup=unused_lookup,
                egress_probe=lambda: US_GEO,
            )
            verdict = backend._verify_egress(0.0)

        self.assertEqual(verdict["egress"], vpn_backend.EGRESS_US)
        self.assertEqual(verdict["ip"], US_GEO.ip)
        self.assertEqual(lookups, [])

    def test_egress_probe_falls_back_to_the_geo_providers(self):
        lookups = []

        def failing_probe():
            raise geo.GeoLookupError("trace endpoint blocked")

        def us_lookup(**kwargs):
            lookups.append(kwargs)
            return US_GEO

        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, geo_lookup=us_lookup, egress_probe=failing_probe
            )
            verdict = backend._verify_egress(0.0)

        self.assertEqual(verdict["egress"], vpn_backend.EGRESS_US)
        self.assertEqual(lookups, [{"use_cache": False}])

    def test_an_injected_geo_lookup_keeps_the_egress_probe_off(self):
        with tempfile.TemporaryDirectory() as tmp:
            default = vpn_backend.VpnBackend(state_dir=tmp)
            injected = vpn_backend.VpnBackend(
                state_dir=tmp, geo_lookup=lambda **kwargs: US_GEO
            )
            explicit = vpn_backend.VpnBackend(
                state_dir=tmp, egress_probe=lambda: US_GEO
            )

        self.assertIs(default._egress_probe, vpn_backend.default_egress_probe)
        self.assertIsNone(injected._egress_probe)
        self.assertIsNotNone(explicit._egress_probe)


class TestVpnLifecycle(unittest.TestCase):
    def test_openvpn_path_resolves_to_an_absolute_binary(self):
        resolved = vpn_backend.openvpn_path()
        if resolved is not None:
            self.assertTrue(os.path.isabs(resolved))
            self.assertNotEqual(resolved, "openvpn")

    def test_default_runner_builds_one_admin_prompt(self):
        completed = SimpleNamespace(returncode=0, stdout="", stderr="")
        with mock.patch.object(vpn_backend.subprocess, "run", return_value=completed) as run:
            vpn_backend.osascript_runner(
                [["/opt/homebrew/sbin/openvpn", "--config", "/tmp/x"], ["/bin/sh", "-c", "true"]]
            )
        command = run.call_args.args[0]
        self.assertEqual(command[0], "/usr/bin/osascript")
        source = command[2]
        self.assertIn("with administrator privileges", source)
        self.assertIn("/opt/homebrew/sbin/openvpn", source)
        self.assertIn(" && ", source)

    def test_start_uses_an_absolute_openvpn_path_and_chowns_its_files(self):
        holder = {}
        runner = FakePrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=runner,
                geo_lookup=lambda **kwargs: US_GEO,
                openvpn=FAKE_OPENVPN,
            )
            holder["backend"] = backend
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                result = backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)

            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(len(runner.calls[0]), 4)
            remove, submit, ownership, flush = runner.calls[0]

            # 1. clear any previous launchd job, tolerantly (exit 0).
            self.assertEqual(remove[:2], ["/bin/sh", "-c"])
            self.assertIn(f"/bin/launchctl remove {vpn_backend.LAUNCHD_LABEL}", remove[2])
            self.assertTrue(remove[2].endswith("exit 0"))

            # 2. hand OpenVPN to launchd, which supervises the foreground process.
            self.assertEqual(submit[:3], ["/bin/launchctl", "submit", "-l"])
            self.assertEqual(submit[3], vpn_backend.LAUNCHD_LABEL)
            binary = submit[submit.index("--") + 1]
            self.assertEqual(binary, FAKE_OPENVPN)
            self.assertTrue(os.path.isabs(binary), submit)
            self.assertNotEqual(binary, "openvpn")
            self.assertTrue(binary.endswith("openvpn"))
            self.assertNotIn("--daemon", submit)
            for flag in (
                "--config",
                "--auth-user-pass",
                "--writepid",
                "--log-append",
                "--data-ciphers-fallback",
            ):
                self.assertIn(flag, submit)
            self.assertIn("AES-128-CBC", submit)
            self.assertEqual(submit[submit.index("--config") + 1], str(backend.profile_file))
            self.assertEqual(submit[submit.index("--writepid") + 1], str(backend.pid_file))
            self.assertEqual(submit[submit.index("--log-append") + 1], str(backend.log_file))

            # 3. chown the root-owned files back to this user.
            self.assertEqual(ownership[:2], ["/bin/sh", "-c"])
            self.assertIn("chown", ownership[2])
            self.assertIn(vpn_backend._current_user(), ownership[2])
            self.assertIn(str(backend.pid_file), ownership[2])
            self.assertIn(str(backend.log_file), ownership[2])

            # 4. drop the resolver cache now that the routes changed.
            self.assertEqual(flush[:2], ["/bin/sh", "-c"])
            self.assertIn("/usr/bin/dscacheutil -flushcache", flush[2])
            self.assertIn("mDNSResponder", flush[2])

            self.assertTrue(result["started"])
            self.assertTrue(result["running"])
            self.assertEqual(result["pid"], 4242)
            self.assertEqual(result["egress"], vpn_backend.EGRESS_US)
            self.assertEqual(result["ip"], US_GEO.ip)
            self.assertEqual(result["city"], "Fort Worth")
            self.assertEqual(result["server"], "1.1.1.1")
            self.assertEqual(result["servers"][0]["proto"], "udp")

            state = json.loads(backend.state_file.read_text(encoding="utf-8"))
            self.assertTrue(state["running"])
            self.assertEqual(state["egress"], vpn_backend.EGRESS_US)
            self.assertTrue(backend.profile_file.exists())
            self.assertEqual(backend.credentials_file.stat().st_mode & 0o777, 0o600)

    def test_start_skips_an_unusable_candidate_instead_of_aborting(self):
        holder = {}
        runner = FakePrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=runner,
                geo_lookup=lambda **kwargs: US_GEO,
                openvpn=FAKE_OPENVPN,
            )
            holder["backend"] = backend
            stderr = io.StringIO()
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with redirect_stderr(stderr):
                    result = backend.start(
                        servers=[
                            unusable_server(ip="174.85.114.42"),
                            vpn_server(ip="9.9.9.9"),
                        ],
                        count=2,
                        timeout=0.05,
                        poll_interval=0.0,
                    )
            profile = backend.profile_file.read_text(encoding="utf-8")

        self.assertTrue(result["running"])
        self.assertEqual(result["server"], "9.9.9.9")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["skipped"], ["174.85.114.42: no OpenVPN config"])
        self.assertIn("Skipped 1 unusable server", result["warning"])
        self.assertIn("174.85.114.42: no OpenVPN config", result["warning"])
        self.assertIn("Skipped 1 unusable server", stderr.getvalue())
        self.assertNotIn("174.85.114.42", profile)
        self.assertIn("remote 9.9.9.9 1194 udp", profile)

    def test_start_rolls_back_when_the_lookup_never_answers(self):
        def failing(**kwargs):
            raise geo.GeoLookupError("providers down")

        holder = {}
        runner = FakePrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=runner, geo_lookup=failing, openvpn=FAKE_OPENVPN
            )
            holder["backend"] = backend
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                result = backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)

        self.assertEqual(result["egress"], vpn_backend.EGRESS_UNKNOWN)
        self.assertIn("egress unknown", result["error"])
        # An unverifiable tunnel is rolled back instead of left hijacking the
        # default route, and nothing privileged runs twice.
        self.assertFalse(result["running"])
        self.assertEqual(len(runner.calls), 1)

    def test_start_rolls_back_a_tunnel_whose_egress_is_not_the_target(self):
        for verdict in (vpn_backend.EGRESS_UNKNOWN, vpn_backend.EGRESS_NOT_US):
            with self.subTest(verdict=verdict):
                holder = {}
                runner = FakePrivilegedRunner(
                    on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
                )
                with tempfile.TemporaryDirectory() as tmp:
                    backend = vpn_backend.VpnBackend(
                        state_dir=tmp,
                        runner=runner,
                        geo_lookup=lambda **kwargs: US_GEO,
                        openvpn=FAKE_OPENVPN,
                    )
                    holder["backend"] = backend
                    with mock.patch.object(
                        backend, "_verify_egress", return_value={"egress": verdict}
                    ):
                        with mock.patch.object(
                            vpn_backend, "_pid_alive", return_value=True
                        ):
                            result = backend.start(
                                servers=[vpn_server(ip="1.1.1.1")],
                                timeout=0.05,
                                poll_interval=0.0,
                            )
                    state = json.loads(backend.state_file.read_text(encoding="utf-8"))

                self.assertFalse(result["running"])
                self.assertFalse(result["started"])
                self.assertIsNone(result["pid"])
                if verdict == vpn_backend.EGRESS_UNKNOWN:
                    self.assertIn("egress unknown", result["error"])
                else:
                    self.assertIn("not US", result["error"])
                self.assertEqual(result["bad_servers"], ["1.1.1.1"])
                self.assertFalse(state["running"])
                self.assertFalse(state["started"])
                # The fake runner is not the live one, so the rollback adds no
                # privileged batch and never touches a real management socket.
                self.assertEqual(len(runner.calls), 1)

    def test_start_reports_missing_pid(self):
        runner = FakePrivilegedRunner()
        lookups = []

        def lookup(**kwargs):  # pragma: no cover - must not be reached
            lookups.append(kwargs)
            return US_GEO

        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=runner, geo_lookup=lookup, openvpn=FAKE_OPENVPN
            )
            result = backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)

        self.assertFalse(result["started"])
        self.assertFalse(result["running"])
        self.assertIn("did not report a pid", result["error"])
        self.assertEqual(lookups, [])

    def test_a_stop_request_cancels_a_start_waiting_for_its_pid(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=runner, geo_lookup=lambda **kw: US_GEO,
                openvpn=FAKE_OPENVPN,
            )
            # A second backend on the same state dir stands in for the
            # ``vpn stop`` process: it only leaves its request here.
            other = vpn_backend.VpnBackend(state_dir=tmp, runner=busy_runner)
            timer = threading.Timer(0.2, other._request_stop)
            timer.start()
            self.addCleanup(timer.cancel)
            started = time.monotonic()
            with mock.patch.object(vpn_backend, "CANCEL_PID_GRACE", 0.05):
                result = backend.start(servers=[vpn_server()], timeout=10.0, poll_interval=0.05)
            elapsed = time.monotonic() - started
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertLess(elapsed, 2.0, "the start must give up instead of waiting 10 s")
        self.assertTrue(result["cancelled"])
        self.assertEqual(result["error_code"], vpn_backend.ERROR_START_CANCELLED)
        self.assertFalse(result["running"])
        # A cancel says nothing about the relay: it is not demoted.
        self.assertNotIn("1.1.1.1", result.get("bad_servers") or [])
        self.assertTrue(state["cancelled"])
        self.assertEqual(len(runner.calls), 1)

    def test_a_stop_request_older_than_the_start_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=FakePrivilegedRunner())
            backend._request_stop()
            self.assertFalse(backend._stop_requested(), "outside a start nothing is cancelled")
            with backend._cancel_scope(time.time() + 1.0):
                self.assertFalse(backend._stop_requested())
            with backend._cancel_scope(time.time() - 60.0):
                self.assertTrue(backend._stop_requested())
                # A rotate's inner start keeps the outer (older) scope.
                with backend._cancel_scope(time.time() + 60.0):
                    self.assertTrue(backend._stop_requested())

    def test_a_cancelled_start_before_launch_raises_and_launches_nothing(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=runner, geo_lookup=lambda **kw: US_GEO,
                openvpn=FAKE_OPENVPN,
            )
            original = backend._lifecycle_lock

            @contextlib.contextmanager
            def lock_then_request(*args, **kwargs):
                with original(*args, **kwargs):
                    # The stop arrived while this start waited for the lock.
                    vpn_backend.VpnBackend(state_dir=tmp, runner=busy_runner)._request_stop()
                    yield

            with mock.patch.object(backend, "_lifecycle_lock", lock_then_request):
                with self.assertRaises(vpn_backend.VpnStartCancelled):
                    backend.start(servers=[vpn_server()], timeout=5.0, poll_interval=0.05)

        self.assertEqual(runner.calls, [])

    def test_user_stop_asks_a_running_start_to_give_up_and_clears_its_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            holder = vpn_backend.VpnBackend(state_dir=tmp, runner=FakePrivilegedRunner())
            stopper = vpn_backend.VpnBackend(state_dir=tmp, runner=FakePrivilegedRunner())
            entered = threading.Event()
            seen = []

            def hold_the_lock():
                with holder._lifecycle_lock(), holder._cancel_scope(time.time()):
                    entered.set()
                    deadline = time.monotonic() + 10.0
                    while time.monotonic() < deadline and not holder._stop_requested():
                        time.sleep(0.02)
                    seen.append(holder._stop_requested())

            thread = threading.Thread(target=hold_the_lock)
            thread.start()
            self.assertTrue(entered.wait(5.0))
            started = time.monotonic()
            stopped = stopper.stop(timeout=0.0)
            elapsed = time.monotonic() - started
            thread.join(5.0)
            marker_left = stopper.stop_request_file.exists()

        self.assertFalse(stopped)
        self.assertEqual(seen, [True])
        self.assertLess(elapsed, 3.0)
        self.assertFalse(marker_left)

    def test_a_reentrant_or_internal_stop_never_cancels_its_own_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=FakePrivilegedRunner())
            with mock.patch.object(backend, "_request_stop") as request:
                with backend._lifecycle_lock():
                    backend.stop(timeout=0.0)  # a switch's stop, same thread
                backend.stop(timeout=0.0, reason="rotated")
            request.assert_not_called()
            with mock.patch.object(backend, "_request_stop", return_value=None) as request:
                backend.stop(timeout=0.0)
            request.assert_called_once_with()

    def test_start_does_not_restart_a_running_tunnel(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=runner, openvpn=FAKE_OPENVPN
            )
            backend.pid_file.write_text("4242\n")
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"
                ):
                    with mock.patch.object(
                        backend,
                        "_verify_egress",
                        return_value={"egress": vpn_backend.EGRESS_US},
                    ):
                        result = backend.start(servers=[vpn_server()], timeout=0.05)
        self.assertTrue(result["already_running"])
        self.assertFalse(result["started"])
        # The existing tunnel egress-verified as US, so it stays reported running.
        self.assertTrue(result["running"])
        self.assertEqual(result["pid"], 4242)
        self.assertNotIn("error", result)
        self.assertEqual(runner.calls, [])

    def test_start_verifies_an_already_running_tunnel_before_trusting_it(self):
        runner = FakePrivilegedRunner()
        verdicts = []

        def verify(timeout=0.0, **kwargs):
            verdicts.append(timeout)
            return {"egress": vpn_backend.EGRESS_US}

        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=runner, openvpn=FAKE_OPENVPN
            )
            backend.pid_file.write_text("4242\n")
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"
                ):
                    with mock.patch.object(backend, "_verify_egress", side_effect=verify):
                        backend.start(servers=[vpn_server()], timeout=30.0)

        # The short-circuit now asks for a real egress verdict, capped so a
        # stale tunnel cannot hang the command.
        self.assertEqual(len(verdicts), 1)
        self.assertLessEqual(verdicts[0], 20.0)

    def test_start_rolls_back_an_already_running_tunnel_that_is_not_us(self):
        for verdict in (vpn_backend.EGRESS_NOT_US, vpn_backend.EGRESS_UNKNOWN):
            with self.subTest(verdict=verdict):
                runner = FakePrivilegedRunner()
                with tempfile.TemporaryDirectory() as tmp:
                    backend = vpn_backend.VpnBackend(
                        state_dir=tmp, runner=runner, openvpn=FAKE_OPENVPN
                    )
                    backend.pid_file.write_text("4242\n")
                    backend.write_state(
                        {
                            "running": True,
                            "server": "1.1.1.1",
                            "servers": [
                                {"ip": "1.1.1.1", "port": 1194, "proto": "udp"}
                            ],
                        }
                    )
                    with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                        with mock.patch.object(
                            vpn_backend,
                            "_process_comm",
                            return_value="/opt/homebrew/sbin/openvpn",
                        ):
                            with mock.patch.object(
                                backend,
                                "_verify_egress",
                                return_value={
                                    "egress": verdict,
                                    "ip": "203.0.113.5",
                                    "country": "Germany",
                                    "country_code": "DE",
                                },
                            ):
                                result = backend.start(timeout=0.05)
                    state = json.loads(backend.state_file.read_text(encoding="utf-8"))

                self.assertTrue(result["already_running"])
                self.assertFalse(result["running"])
                self.assertFalse(result["started"])
                self.assertIsNone(result["pid"])
                if verdict == vpn_backend.EGRESS_UNKNOWN:
                    self.assertIn("egress unknown", result["error"])
                else:
                    # The message names the exit that was actually seen, so a
                    # dead handshake is not mistaken for a wrong country.
                    self.assertIn("203.0.113.5", result["error"])
                    self.assertIn("DE", result["error"])
                    self.assertIn("not US", result["error"])
                self.assertEqual(result["bad_servers"], ["1.1.1.1"])
                self.assertFalse(state["running"])
                self.assertTrue(state["already_running"])
                self.assertEqual(state["bad_servers"], ["1.1.1.1"])
                # A fake runner never touches a real management socket, so the
                # rollback adds no privileged batch.
                self.assertEqual(runner.calls, [])

    def test_start_refuses_a_second_country_without_touching_the_tunnel(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=runner, openvpn=FAKE_OPENVPN, country="SG"
            )
            backend.pid_file.write_text("4242\n")
            backend.write_state(
                {
                    "running": True,
                    "server": "1.1.1.1",
                    "servers": [{"ip": "1.1.1.1", "port": 1194, "proto": "udp"}],
                    "bad_servers": ["9.9.9.9"],
                }
            )
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend,
                    "_process_comm",
                    return_value="/opt/homebrew/sbin/openvpn",
                ):
                    with mock.patch.object(backend, "_verify_egress") as verify:
                        result = backend.start(timeout=0.05)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        # The US tunnel is doing exactly what it was asked to do, so asking for
        # SG must not verify it against SG, tear it down, or retire its relay.
        verify.assert_not_called()
        self.assertTrue(result["already_running"])
        self.assertTrue(result["running"])
        self.assertIn("US", result["warning"])
        self.assertIn("SG", result["warning"])
        self.assertEqual(result["error_code"], vpn_backend.ERROR_OTHER_TUNNEL_RUNNING)
        self.assertEqual(result["error"], result["warning"])
        self.assertEqual(state["bad_servers"], ["9.9.9.9"])
        self.assertTrue(state["running"])
        self.assertEqual(runner.calls, [])

    def test_a_local_failure_does_not_blacklist_a_working_relay(self):
        holder = {}
        runner = FakePrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=runner,
                geo_lookup=lambda **kwargs: US_GEO,
                openvpn=FAKE_OPENVPN,
            )
            holder["backend"] = backend
            backend.write_state({"bad_servers": ["9.9.9.9"]})
            with mock.patch.object(
                backend, "_verify_egress", return_value={"egress": vpn_backend.EGRESS_US}
            ):
                with mock.patch.object(
                    backend,
                    "_apply_leak_protection",
                    side_effect=vpn_backend.VpnBackendError("kill switch refused"),
                ):
                    with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                        result = backend.start(
                            servers=[vpn_server(ip="1.1.1.1")],
                            timeout=0.05,
                            poll_interval=0.0,
                        )
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        # The tunnel came up and its US exit was verified, so the relay is fine;
        # only our own firewall step failed and must not demote it for good.
        self.assertEqual(result["error"], "kill switch refused")
        self.assertNotIn("1.1.1.1", result["bad_servers"])
        self.assertEqual(result["bad_servers"], ["9.9.9.9"])
        self.assertEqual(state["bad_servers"], ["9.9.9.9"])
        self.assertFalse(state["running"])

    def test_egress_reason_names_the_exit_that_was_seen(self):
        backend = vpn_backend.VpnBackend(runner=FakePrivilegedRunner())
        named = backend._egress_reason(
            {
                "egress": vpn_backend.EGRESS_NOT_US,
                "ip": "203.0.113.5",
                "country": "Germany",
                "country_code": "DE",
            }
        )
        self.assertIn("203.0.113.5", named)
        self.assertIn("DE", named)
        self.assertIn("not US", named)

        unknown = backend._egress_reason(
            {"egress": vpn_backend.EGRESS_UNKNOWN, "error": "providers down"}
        )
        self.assertIn("egress unknown", unknown)
        self.assertIn("providers down", unknown)

        bare = backend._egress_reason({"egress": vpn_backend.EGRESS_NOT_US})
        self.assertIn("not US", bare)

    def test_rollback_through_the_live_seam_removes_the_launchd_job(self):
        holder = {}
        runner = FakePrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(vpn_backend, "osascript_runner", runner):
                backend = vpn_backend.VpnBackend(
                    state_dir=tmp,
                    runner=runner,
                    geo_lookup=lambda **kwargs: DE_GEO,
                    openvpn=FAKE_OPENVPN,
                )
                holder["backend"] = backend
                with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                    # The kill under test is the launchd batch; the wait that
                    # follows it is covered by the stop tests.
                    with mock.patch.object(
                        vpn_backend.VpnBackend, "_wait_for_exit", return_value=True
                    ):
                        result = backend.start(
                            servers=[vpn_server(ip="1.1.1.1")],
                            timeout=0.05,
                            poll_interval=0.0,
                        )

        self.assertEqual(result["egress"], vpn_backend.EGRESS_NOT_US)
        self.assertFalse(result["running"])
        self.assertIn("203.0.113.5", result["error"])
        self.assertIn("not US", result["error"])
        # 1: the launch, 2: the rollback, which must remove the job rather than
        # only signal through the socket so launchd cannot bring it back.
        self.assertEqual(len(runner.calls), 2)
        remove, kill, flush = runner.calls[1]
        self.assertEqual(remove[:2], ["/bin/sh", "-c"])
        self.assertIn(f"/bin/launchctl remove {vpn_backend.LAUNCHD_LABEL}", remove[2])
        self.assertTrue(remove[2].endswith("exit 0"))
        self.assertIn("/bin/kill -TERM 4242", kill[2])
        self.assertIn("/usr/bin/dscacheutil -flushcache", flush[2])
        self.assertIn("mDNSResponder", flush[2])

    def test_start_defaults_to_eight_remotes(self):
        holder = {}
        runner = FakePrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        candidates = [vpn_server(ip=f"10.0.0.{n}") for n in range(1, 10)]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=runner,
                geo_lookup=lambda **kwargs: US_GEO,
                openvpn=FAKE_OPENVPN,
            )
            holder["backend"] = backend
            with mock.patch.object(
                vpn_backend.VpnBackend, "list_servers", return_value=candidates
            ) as list_servers:
                with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                    result = backend.start(timeout=0.05, poll_interval=0.0)
            profile = backend.profile_file.read_text(encoding="utf-8")

        # Walking past a bad relay needs spare remotes, so the default window
        # is eight of them.
        list_servers.assert_called_once_with(8)
        self.assertEqual(result["count"], 8)
        self.assertEqual(len(result["servers"]), 8)
        self.assertEqual(profile.count("\nremote 10.0.0."), 8)

    def test_rotate_defaults_to_eight_remotes(self):
        holder = {}
        runner = FakePrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        candidates = [vpn_server(ip=f"10.0.0.{n}") for n in range(1, 10)]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=runner,
                geo_lookup=lambda **kwargs: US_GEO,
                openvpn=FAKE_OPENVPN,
            )
            holder["backend"] = backend
            with mock.patch.object(
                vpn_backend.VpnBackend, "list_servers", return_value=candidates
            ):
                with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                    result = backend.rotate(
                        index_next=0, timeout=0.05, poll_interval=0.0
                    )

        self.assertEqual(result["count"], 8)
        self.assertEqual(len(result["servers"]), 8)

    def test_start_without_openvpn_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=busy_runner)
            with mock.patch.object(vpn_backend, "openvpn_path", return_value=None):
                with self.assertRaises(vpngate.OpenVpnNotFoundError):
                    backend.start(servers=[vpn_server()])

    def test_start_rejects_an_index_past_the_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=FakePrivilegedRunner(), openvpn=FAKE_OPENVPN
            )
            with self.assertRaises(vpn_backend.VpnBackendError) as caught:
                backend.start(servers=[vpn_server()], index=4)
        self.assertIn("index 4", str(caught.exception))

    def test_start_demotes_bad_servers_behind_clean_candidates(self):
        holder = {}
        runner = FakePrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        candidates = [vpn_server(ip="1.1.1.1"), vpn_server(ip="2.2.2.2")]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=runner,
                geo_lookup=lambda **kwargs: US_GEO,
                openvpn=FAKE_OPENVPN,
            )
            holder["backend"] = backend
            backend.write_state({"bad_servers": ["1.1.1.1"]})
            with mock.patch.object(
                vpn_backend.VpnBackend, "list_servers", return_value=candidates
            ):
                with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                    result = backend.start(
                        index=0, count=2, timeout=0.05, poll_interval=0.0
                    )

        self.assertEqual(result["server"], "2.2.2.2")
        self.assertEqual(
            [endpoint["ip"] for endpoint in result["servers"]],
            ["2.2.2.2", "1.1.1.1"],
        )
        # A US verdict keeps the bad list rather than clearing it.
        self.assertEqual(result["bad_servers"], ["1.1.1.1"])

    def test_start_records_the_primary_server_when_egress_is_not_us(self):
        holder = {}
        runner = FakePrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=runner,
                geo_lookup=lambda **kwargs: DE_GEO,
                openvpn=FAKE_OPENVPN,
            )
            holder["backend"] = backend
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                result = backend.start(
                    servers=[vpn_server(ip="1.1.1.1")],
                    timeout=0.05,
                    poll_interval=0.0,
                )
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertEqual(result["egress"], vpn_backend.EGRESS_NOT_US)
        self.assertEqual(result["bad_servers"], ["1.1.1.1"])
        self.assertEqual(state["bad_servers"], ["1.1.1.1"])
        # The fake runner never lets the code touch a real management socket.
        self.assertEqual(len(runner.calls), 1)

    def test_stop_preserves_the_bad_servers_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=busy_runner)
            backend.write_state({"bad_servers": ["1.1.1.1"], "running": True})
            backend._record_stop()
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertFalse(state["running"])
        self.assertEqual(state["bad_servers"], ["1.1.1.1"])

    def test_stop_prefers_the_management_socket(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=runner)
            backend.pid_file.write_text("4242\n")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(listener.close)
            listener.bind(str(backend.socket_file))
            listener.listen(1)
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                stopped = backend.stop(timeout=0.0)
            accepted, _ = listener.accept()
            accepted.close()
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertTrue(stopped)
        self.assertEqual(runner.calls, [])
        self.assertFalse(state["running"])

    def test_stop_removes_the_launchd_job_when_the_tunnel_respawns(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            # The live runner identity is what arms the privileged fallback; the
            # fake keeps the batch recorded instead of executed.
            with mock.patch.object(vpn_backend, "osascript_runner", runner):
                backend = vpn_backend.VpnBackend(state_dir=tmp, runner=runner)
                backend.pid_file.write_text("4242\n")
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.addCleanup(listener.close)
                listener.bind(str(backend.socket_file))
                listener.listen(1)
                # No job seen before the stop, so the socket stop runs first
                # (pinned: a host without launchctl answers "unknown").
                with mock.patch.object(vpn_backend, "_pid_alive", return_value=True), mock.patch.object(
                    backend, "_launchd_job_loaded", return_value=False
                ):
                    with mock.patch.object(
                        vpn_backend,
                        "_process_comm",
                        return_value="/opt/homebrew/sbin/openvpn",
                    ):
                        stopped = backend.stop(timeout=0.0)
                listener.setblocking(False)
                accepted, _ = listener.accept()
                accepted.close()
                state = json.loads(backend.state_file.read_text(encoding="utf-8"))
                pid_file_gone = not backend.pid_file.exists()

        self.assertTrue(stopped)
        self.assertEqual(len(runner.calls), 1)
        remove, kill, flush = runner.calls[0]
        self.assertEqual(remove[:2], ["/bin/sh", "-c"])
        self.assertIn(f"/bin/launchctl remove {vpn_backend.LAUNCHD_LABEL}", remove[2])
        self.assertTrue(remove[2].endswith("exit 0"))
        self.assertEqual(kill[:2], ["/bin/sh", "-c"])
        self.assertIn("/bin/kill -TERM 4242", kill[2])
        self.assertIn("/usr/bin/dscacheutil -flushcache", flush[2])
        self.assertIn("mDNSResponder", flush[2])
        self.assertFalse(state["running"])
        self.assertTrue(pid_file_gone)

    def test_stop_detects_a_respawn_that_only_shows_up_on_a_later_poll(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(vpn_backend, "osascript_runner", runner):
                backend = vpn_backend.VpnBackend(state_dir=tmp, runner=runner)
                with mock.patch.object(backend, "_launchd_job_loaded", return_value=True):
                    with mock.patch.object(
                        backend, "running_pid", side_effect=[None, 4242]
                    ) as probe:
                        pid = backend._respawned_pid(0.0, poll_interval=0.0)

        self.assertEqual(pid, 4242)
        self.assertEqual(probe.call_count, 2)

    def test_respawn_check_does_not_wait_when_no_launchd_job_is_loaded(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(vpn_backend, "osascript_runner", runner):
                backend = vpn_backend.VpnBackend(state_dir=tmp, runner=runner)
                with mock.patch.object(backend, "_launchd_job_loaded", return_value=False):
                    with mock.patch.object(backend, "running_pid", return_value=None) as probe:
                        started = time.monotonic()
                        pid = backend._respawned_pid(20.0)
                        elapsed = time.monotonic() - started

        self.assertIsNone(pid)
        self.assertEqual(probe.call_count, 1)
        self.assertLess(elapsed, 0.5)

    def test_respawn_window_is_short_even_with_a_long_stop_timeout(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(vpn_backend, "osascript_runner", runner):
                backend = vpn_backend.VpnBackend(state_dir=tmp, runner=runner)
                with mock.patch.object(backend, "_launchd_job_loaded", return_value=None):
                    with mock.patch.object(backend, "running_pid", return_value=None):
                        started = time.monotonic()
                        pid = backend._respawned_pid(20.0, poll_interval=0.05)
                        elapsed = time.monotonic() - started

        self.assertIsNone(pid)
        self.assertLess(elapsed, vpn_backend.RESPAWN_CHECK_TIMEOUT + 0.5)
        self.assertGreaterEqual(elapsed, vpn_backend.RESPAWN_CHECK_TIMEOUT - 0.1)

    def test_respawned_pid_returns_none_for_an_injected_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=FakePrivilegedRunner()
            )
            with mock.patch.object(backend, "running_pid") as probe:
                self.assertIsNone(backend._respawned_pid(10.0))
        probe.assert_not_called()

    def test_stop_falls_back_to_launchd_removal_and_a_kill(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=runner)
            backend.pid_file.write_text("4242\n")
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"
                ):
                    stopped = backend.stop(timeout=0.0)
            remove, kill, flush = runner.calls[0]

        self.assertTrue(stopped)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(remove[:2], ["/bin/sh", "-c"])
        self.assertIn(f"/bin/launchctl remove {vpn_backend.LAUNCHD_LABEL}", remove[2])
        self.assertTrue(remove[2].endswith("exit 0"))
        self.assertEqual(kill[:2], ["/bin/sh", "-c"])
        self.assertIn("/bin/kill -TERM 4242", kill[2])
        self.assertIn("/usr/bin/dscacheutil -flushcache", flush[2])
        self.assertIn("mDNSResponder", flush[2])

    def test_stop_never_kills_an_unrelated_pid(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=runner)
            backend.pid_file.write_text("4242\n")
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/usr/bin/python3"
                ):
                    with self.assertRaises(vpn_backend.VpnBackendError):
                        backend.stop(timeout=0.0)
        self.assertEqual(runner.calls, [])

    def test_stop_without_a_pid_is_a_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=busy_runner)
            self.assertFalse(backend.stop(timeout=0.0))

    def test_rotate_stops_then_starts_on_the_next_set(self):
        holder = {}
        runner = FakePrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        candidates = [
            vpn_server(ip="1.1.1.1"),
            vpn_server(ip="2.2.2.2"),
            vpn_server(ip="3.3.3.3"),
            vpn_server(ip="4.4.4.4"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=runner,
                geo_lookup=lambda **kwargs: US_GEO,
                openvpn=FAKE_OPENVPN,
            )
            holder["backend"] = backend
            backend.write_state({"index": 0, "count": 2})
            with mock.patch.object(
                vpn_backend.VpnBackend, "list_servers", return_value=candidates
            ):
                with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                    with mock.patch.object(backend, "stop", wraps=backend.stop) as stop:
                        result = backend.rotate(
                            index_next=2, count=2, timeout=0.05, poll_interval=0.0
                        )

        stop.assert_called_once()
        self.assertEqual(result["index"], 2)
        self.assertEqual(result["server"], "3.3.3.3")
        self.assertEqual(result["egress"], vpn_backend.EGRESS_US)

    def test_rotate_wraps_to_the_first_set_past_the_end(self):
        holder = {}
        runner = FakePrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=runner,
                geo_lookup=lambda **kwargs: US_GEO,
                openvpn=FAKE_OPENVPN,
            )
            holder["backend"] = backend
            with mock.patch.object(
                vpn_backend.VpnBackend, "list_servers", return_value=[vpn_server()]
            ):
                with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                    result = backend.rotate(index_next=7, count=4, timeout=0.05, poll_interval=0.0)

        self.assertEqual(result["index"], 0)
        self.assertIn("wrapped", result["note"])

    def test_status_needs_no_privileges(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=busy_runner, geo_lookup=lambda **kwargs: US_GEO
            )
            backend.pid_file.write_text("4242\n")
            backend.write_state(
                {"index": 1, "count": 2, "server": "1.1.1.1", "servers": [{"ip": "1.1.1.1"}]}
            )
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"
                ):
                    status = backend.status()

        self.assertTrue(status["running"])
        self.assertEqual(status["pid"], 4242)
        self.assertEqual(status["server"], "1.1.1.1")
        self.assertEqual(status["ip"], US_GEO.ip)
        self.assertEqual(status["country"], "United States")
        self.assertEqual(status["egress"], vpn_backend.EGRESS_US)
        self.assertEqual(status["index"], 1)
        self.assertEqual(status["log_file"], str(backend.log_file))

    def test_status_skips_the_network_when_stopped(self):
        def lookup(**kwargs):  # pragma: no cover - must not be reached
            raise AssertionError("a stopped tunnel needs no egress lookup")

        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=busy_runner, geo_lookup=lookup
            )
            status = backend.status()

        self.assertFalse(status["running"])
        self.assertIsNone(status["pid"])
        self.assertEqual(status["egress"], vpn_backend.EGRESS_DOWN)
        self.assertEqual(status["ip"], "")

    def test_status_treats_a_reused_pid_as_stopped(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=busy_runner)
            backend.pid_file.write_text("4242\n")
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/usr/bin/other"
                ):
                    status = backend.status()
        self.assertFalse(status["running"])
        self.assertIsNone(status["pid"])

    def test_list_servers_passes_the_limit_through(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            with mock.patch.object(vpn_backend.vpngate, "get_us_servers") as get_servers:
                get_servers.return_value = [vpn_server()]
                servers = backend.list_servers(3)
        get_servers.assert_called_once_with(limit=3, timeout=15.0, fetcher=None)
        self.assertEqual(len(servers), 1)

    def test_current_remote_reads_the_peer_from_the_management_socket(self):
        payload = (
            b">TITLE,OpenVPN 2.6.11\n"
            b">STATE:1699999900,CONNECTED,SUCCESS,10.211.1.10,130.215.223.9\n"
            b">STATE:1699999999,CONNECTED,SUCCESS,10.211.1.150,47.185.19.135,1194\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=busy_runner)
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(listener.close)
            listener.bind(str(backend.socket_file))
            listener.listen(1)

            def answer():
                accepted, _ = listener.accept()
                with accepted:
                    accepted.recv(1024)
                    accepted.sendall(payload)

            server = threading.Thread(target=answer, daemon=True)
            server.start()
            remote = backend.current_remote()
            server.join(5.0)

        self.assertEqual(remote, "47.185.19.135:1194")

    def test_current_remote_falls_back_to_the_committed_log_peer(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=busy_runner)
            backend.log_file.write_text(
                "Peer Connection Initiated with [AF_INET]1.2.3.4:1194\n"
                "Initialization Sequence Completed\n",
                encoding="utf-8",
            )
            committed = backend.current_remote()

            with open(backend.log_file, "a", encoding="utf-8") as handle:
                handle.write("SIGUSR1[soft,auth-failure] received, process restarting\n")
            after_restart = backend.current_remote()

            with open(backend.log_file, "a", encoding="utf-8") as handle:
                handle.write("AUTH: Received control message: AUTH_FAILED\n")
            after_failure = backend.current_remote()

            backend.log_file.write_text(
                "Peer Connection Initiated with [AF_INET]1.2.3.4:1194\n",
                encoding="utf-8",
            )
            uncommitted = backend.current_remote()

        self.assertEqual(committed, "1.2.3.4:1194")
        self.assertEqual(after_restart, "")
        self.assertEqual(after_failure, "")
        self.assertEqual(uncommitted, "")

    def test_status_includes_the_connected_remote(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=busy_runner)
            backend.pid_file.write_text("4242\n")
            backend.write_state({"server": "130.215.223.9"})
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"
                ):
                    with mock.patch.object(
                        backend, "current_remote", return_value="47.185.19.135:1194"
                    ):
                        running = backend.status(check_egress=False)
            backend.pid_file.unlink()
            with mock.patch.object(backend, "current_remote") as probe:
                stopped = backend.status(check_egress=False)

        self.assertEqual(running["remote"], "47.185.19.135:1194")
        self.assertEqual(running["server"], "130.215.223.9")
        self.assertEqual(stopped["remote"], "")
        probe.assert_not_called()


# ---------------------------------------------------------------------------
# tor_backend
# ---------------------------------------------------------------------------


def lazy_vpn_server(ip, provider="vpngate-mirror", resolver=None, mergeable=True):
    """A relay whose profile is fetched on first use, like the VPNGate mirror's."""
    from us_proxy import vpn_providers

    return vpn_providers.VpnServer(
        id=f"{provider}:{ip}",
        provider=provider,
        provider_name="VPNGate mirror",
        hostname=f"vpn-{ip}",
        ip=ip,
        username="vpn",
        password="vpn",
        mergeable=mergeable,
        _config_resolver=resolver or (lambda timeout, ip=ip: openvpn_config(ip=ip)),
    )


class TestConnectPathSpeed(LeakProtectionHarness):
    """The connect path's waits, polls and lookups stay short on the live seam."""

    def test_build_profile_fetches_lazy_profiles_of_the_primary_provider_at_once(self):
        from us_proxy import vpn_providers

        barrier = threading.Barrier(3, timeout=5.0)

        def concurrent(timeout, ip):
            # Each fetch waits for the other two: a sequential loop would
            # deadlock here (and fail on the barrier timeout).
            barrier.wait()
            return openvpn_config(ip=ip)

        servers = [
            lazy_vpn_server("10.0.0.1", resolver=lambda t: concurrent(t, "10.0.0.1")),
            lazy_vpn_server("10.0.0.2", resolver=lambda t: concurrent(t, "10.0.0.2")),
            lazy_vpn_server("10.0.0.3", resolver=lambda t: concurrent(t, "10.0.0.3")),
            # Another provider is never merged, so its profile is not fetched.
            lazy_vpn_server(
                "10.9.9.9",
                provider="riseup",
                resolver=lambda t: self.fail("a non-primary provider was fetched"),
            ),
        ]
        spy = mock.patch.object(
            vpn_providers,
            "resolve_configs_parallel",
            wraps=vpn_providers.resolve_configs_parallel,
        )
        with tempfile.TemporaryDirectory() as tmp, spy as parallel:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            text = backend.build_profile(
                servers, Path(tmp) / "p.ovpn", allow_cert_filter=True
            ).read_text(encoding="utf-8")

        parallel.assert_called_once()
        self.assertEqual(
            [s.ip for s in parallel.call_args.args[0]], ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
        )
        for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
            self.assertIn(f"remote {ip} 1194 udp", text)
        self.assertNotIn("10.9.9.9", text)
        self.assertEqual(backend.skipped_candidates, [])

    def test_build_profile_reports_failed_lazy_fetches_without_refetching(self):
        calls = []

        def broken(timeout):
            calls.append("broken")
            raise vpn_backend.VpnBackendError("mirror timed out")

        def empty(timeout):
            calls.append("empty")
            return ""

        servers = [
            lazy_vpn_server("10.0.0.1", resolver=broken),
            lazy_vpn_server("10.0.0.2", resolver=empty),
            lazy_vpn_server("10.0.0.3"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            text = backend.build_profile(
                servers, Path(tmp) / "p.ovpn", allow_cert_filter=True
            ).read_text(encoding="utf-8")

        # The two failures are skipped with the reasons the sequential loop
        # gave, and neither relay is fetched a second time.
        self.assertEqual(sorted(calls), ["broken", "empty"])
        self.assertEqual(
            backend.skipped_candidates,
            ["10.0.0.1: mirror timed out", "10.0.0.2: no OpenVPN config"],
        )
        self.assertEqual([s.ip for s in backend.usable_candidates], ["10.0.0.3"])
        self.assertIn("remote 10.0.0.3 1194 udp", text)

    def test_profile_fails_over_after_five_seconds(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            text = backend.build_profile([vpn_server()], Path(tmp) / "p.ovpn").read_text("utf-8")
        self.assertIn("connect-timeout 5", text.splitlines())

    def test_launch_waits_for_launchd_only_while_the_old_job_is_listed(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            remove = backend._launch_commands(FAKE_OPENVPN)[0][2]
            ownership = backend._ownership_command()[2]

        self.assertNotIn("sleep 1;", remove)
        self.assertIn(f"/bin/launchctl list {vpn_backend.LAUNCHD_LABEL}", remove)
        self.assertIn("[ $i -lt 4 ]", remove)
        self.assertIn("sleep 0.1", remove)
        self.assertNotIn("sleep 0.5", ownership)
        self.assertIn("sleep 0.1", ownership)
        self.assertIn("[ $i -lt 50 ]", ownership)

    def test_default_egress_probe_races_the_fast_sources(self):
        with mock.patch.object(geo, "fast_egress_probe", return_value=US_GEO) as fast:
            self.assertIs(vpn_backend.default_egress_probe(), US_GEO)
        fast.assert_called_once_with(timeout=vpn_backend.LIVE_EGRESS_PROBE_TIMEOUT)

    def test_exit_city_lookup_is_capped_well_under_a_second(self):
        trace = geo.GeoInfo(ip="47.185.19.135", country_code="US")
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, geo_lookup=lambda **kw: US_GEO, egress_probe=lambda: trace
            )
            with mock.patch.object(geo, "ip_location", return_value=None) as lookup:
                verdict = backend._verify_egress(0.0)
        self.assertEqual(verdict["egress"], vpn_backend.EGRESS_US)
        lookup.assert_called_once_with(
            "47.185.19.135", timeout=vpn_backend.EXIT_LOCATION_TIMEOUT
        )
        self.assertLess(vpn_backend.EXIT_LOCATION_TIMEOUT, 1.0)

    def test_live_probe_reuses_the_disk_cache_and_is_capped(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner)
            with mock.patch.object(latency, "load_disk_cache", return_value=0) as load, \
                    mock.patch.object(latency, "save_disk_cache", return_value=True) as save, \
                    mock.patch.object(latency, "probe_servers", return_value={}) as probe:
                backend._probe_candidates([vpn_server()], {"9.9.9.9"}, live=True)

        load.assert_called_once_with()
        save.assert_called_once_with()
        kwargs = probe.call_args.kwargs
        self.assertIs(kwargs["cache"], latency.DEFAULT_CACHE)
        self.assertEqual(kwargs["max_wait"], vpn_backend.LIVE_PROBE_MAX_WAIT)
        self.assertEqual(kwargs["max_wait"], 1.8)
        self.assertIsInstance(kwargs["cancel_event"], threading.Event)
        self.assertEqual(kwargs["bad_servers"], {"9.9.9.9"})

    def test_offline_probe_never_touches_the_disk_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=FakePrivilegedRunner(), prober=lambda *a, **k: None
            )
            with mock.patch.object(latency, "load_disk_cache") as load, \
                    mock.patch.object(latency, "save_disk_cache") as save, \
                    mock.patch.object(latency, "probe_servers", return_value={}) as probe:
                backend._probe_candidates([vpn_server()], set(), live=False)

        load.assert_not_called()
        save.assert_not_called()
        kwargs = probe.call_args.kwargs
        self.assertNotIn("cache", kwargs)
        self.assertNotIn("max_wait", kwargs)

    def test_a_stop_request_cancels_the_live_probe(self):
        runner = FakePrivilegedRunner()
        seen = {}
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner)

            def probe(servers, **kwargs):
                backend._request_stop()
                seen["cancelled"] = kwargs["cancel_event"].wait(2.0)
                return {}

            with mock.patch.object(latency, "load_disk_cache", return_value=0), \
                    mock.patch.object(latency, "save_disk_cache", return_value=True), \
                    mock.patch.object(latency, "probe_servers", side_effect=probe):
                with backend._cancel_scope(time.time() - 1.0):
                    backend._probe_candidates([vpn_server()], set(), live=True)

        self.assertTrue(seen["cancelled"])

    def test_live_start_waits_for_the_tunnel_route_before_the_egress_probe(self):
        runner = SeamPrivilegedRunner()
        order = []
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(
                tmp, runner, geo_lookup=lambda **kwargs: US_GEO, openvpn=FAKE_OPENVPN
            )
            routes = iter(["", "", "utun4"])

            def tunnel_interface(timeout=3.0):
                device = next(routes, "utun4")
                order.append(("route", device))
                return device

            def verify(timeout=0.0, poll_interval=1.0, target_country=None):
                order.append(("egress", poll_interval))
                return {"egress": vpn_backend.EGRESS_NOT_US}

            with mock.patch.object(backend, "_wait_for_pid", return_value=4242) as wait_pid, \
                    mock.patch.object(backend, "_tunnel_interface", side_effect=tunnel_interface), \
                    mock.patch.object(backend, "_verify_egress", side_effect=verify), \
                    mock.patch.object(backend, "_rollback", side_effect=lambda result, *a, **k: result), \
                    mock.patch.object(vpn_backend.time, "sleep"):
                backend._launch_and_verify(
                    [vpn_server()], FAKE_OPENVPN, 0, 30.0, vpn_backend.POLL_INTERVAL, {}, {}
                )

        # The pid wait polls fast, the route is awaited first, and the egress
        # check retries at most every quarter second.
        self.assertEqual(wait_pid.call_args.args[1], vpn_backend.LIVE_LAUNCH_POLL_INTERVAL)
        self.assertEqual(
            order,
            [
                ("route", ""),
                ("route", ""),
                ("route", "utun4"),
                ("egress", vpn_backend.LIVE_EGRESS_POLL_INTERVAL),
            ],
        )

    def test_a_fake_runner_start_keeps_its_own_poll_interval(self):
        runner = FakePrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp, runner=runner, geo_lookup=lambda **kw: US_GEO, openvpn=FAKE_OPENVPN
            )
            with mock.patch.object(backend, "_wait_for_pid", return_value=None) as wait_pid, \
                    mock.patch.object(backend, "_tunnel_interface") as route:
                backend._launch_and_verify([vpn_server()], FAKE_OPENVPN, 0, 0.0, 0.0, {}, {})
        self.assertEqual(wait_pid.call_args.args[1], 0.0)
        route.assert_not_called()

    def test_auto_batches_each_get_a_capped_slice_of_the_timeout(self):
        from us_proxy import vpn_providers

        def relay(provider, ip):
            return vpn_providers.VpnServer(
                id=f"{provider}:{ip}",
                provider=provider,
                provider_name=provider,
                hostname=ip,
                ip=ip,
                country_code="US",
                config_ovpn=openvpn_config(ip=ip),
            )

        servers = [relay("riseup", "51.15.1.1"), relay("coopvpn", "185.1.1.1")]
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=FakePrivilegedRunner(),
                geo_lookup=lambda **kw: US_GEO,
                openvpn=FAKE_OPENVPN,
                provider="auto",
                prober=lambda ip, port, proto, **kw: latency.ProbeResult(
                    ip, port, proto, True, 20, time.time()
                ),
            )
            backend._helper_active = lambda: True
            timeouts = []

            def attempt(batch, binary, index, timeout, *rest):
                timeouts.append(timeout)
                return {"running": False, "egress": vpn_backend.EGRESS_NOT_US}

            with mock.patch.object(vpn_backend.VpnBackend, "list_servers", return_value=servers), \
                    mock.patch.object(backend, "_launch_and_verify", side_effect=attempt):
                backend.start(timeout=45.0, poll_interval=0.0)

        self.assertGreaterEqual(len(timeouts), 2)
        self.assertEqual(timeouts, [vpn_backend.PER_BATCH_TIMEOUT] * len(timeouts))
        self.assertEqual(vpn_backend.PER_BATCH_TIMEOUT, 18.0)

    def test_dns_candidates_are_probed_concurrently(self):
        runner = SeamPrivilegedRunner()
        barrier = threading.Barrier(len(vpn_backend.TUNNEL_DNS_SERVERS), timeout=5.0)

        def probe(server, *args, **kwargs):
            # Every candidate waits for the others: a sequential loop would
            # fail on the barrier timeout.
            barrier.wait()
            return server == "1.1.1.1"

        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, killswitch=False)
            self._patch_dns()
            with mock.patch.object(vpn_backend.system_dns, "probe", side_effect=probe):
                result = {"servers": []}
                backend._apply_leak_protection(result)
        self.assertEqual(result["dns"], "1.1.1.1")


class TestTorBackend(unittest.TestCase):
    def test_tor_available(self):
        with mock.patch.object(tor_backend.shutil, "which", return_value="/usr/bin/tor"):
            self.assertTrue(tor_backend.tor_available())
        with mock.patch.object(tor_backend.shutil, "which", return_value=None):
            self.assertFalse(tor_backend.tor_available())

    def test_status_uses_pid_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(data_dir=tmp, which=lambda name: None)
            self.assertFalse(backend.status().running)
            backend.pid_file.write_text("4242", encoding="utf-8")
            with mock.patch.object(tor_backend, "_pid_alive", return_value=True):
                with mock.patch.object(tor_backend, "_process_name", return_value="/opt/bin/tor"):
                    with mock.patch.object(tor_backend, "_port_open", return_value=True):
                        status = backend.status()
            self.assertTrue(status.running)
            self.assertEqual(status.pid, 4242)
            self.assertEqual(status.socks_port, tor_backend.DEFAULT_SOCKS_PORT)

    def test_is_running_needs_a_tor_process_and_an_open_socks_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(data_dir=tmp, which=lambda name: None)
            backend.pid_file.write_text("4242", encoding="utf-8")
            cases = [
                # (alive, comm, port open) -> running
                (True, "tor", True, True),
                (True, "tor.real", True, True),  # Tor Browser bundle
                (True, "sleep", True, False),  # recycled PID
                (True, "storaged", True, False),  # recycled PID, "tor" as a substring
                (True, "monitor", True, False),
                (True, "/usr/libexec/storaged", True, False),
                (True, "tor", False, False),  # port not listening
                (True, None, True, False),  # ps unavailable
                (False, "tor", True, False),
            ]
            for alive, comm, port_open, expected in cases:
                with self.subTest(alive=alive, comm=comm, port_open=port_open):
                    backend._running_cache = (None, 0.0, False)
                    with mock.patch.object(tor_backend, "_pid_alive", return_value=alive):
                        with mock.patch.object(tor_backend, "_process_name", return_value=comm):
                            with mock.patch.object(tor_backend, "_port_open", return_value=port_open):
                                self.assertEqual(backend.is_running(), expected)
                                self.assertEqual(backend.status().running, expected)

    def test_stop_never_signals_a_recycled_pid(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(data_dir=tmp, which=lambda name: None)
            backend.pid_file.write_text("1234", encoding="utf-8")
            with mock.patch.object(tor_backend, "_pid_alive", return_value=True):
                with mock.patch.object(tor_backend, "_process_name", return_value="postgres"):
                    with mock.patch.object(tor_backend.os, "kill") as kill:
                        self.assertFalse(backend.stop())
            kill.assert_not_called()
            self.assertFalse(backend.pid_file.exists())

    def test_proxy_url_and_binary_resolution(self):
        backend = tor_backend.TorBackend(socks_port=9150, tor_binary="/opt/tor")
        self.assertEqual(backend.proxy_url, "socks5h://127.0.0.1:9150")
        self.assertEqual(backend.binary, "/opt/tor")
        available = tor_backend.TorBackend(which=lambda name: "/usr/bin/tor")
        self.assertTrue(available.is_available())

    def test_build_command_restricts_exit_nodes(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(
                socks_port=9050, data_dir=tmp, tor_binary="/usr/bin/tor"
            )
            command = backend.build_command()
        self.assertEqual(command[0], "/usr/bin/tor")
        self.assertIn("--ExitNodes", command)
        self.assertEqual(command[command.index("--ExitNodes") + 1], "{us}")
        self.assertIn("--StrictNodes", command)
        self.assertEqual(command[command.index("--StrictNodes") + 1], "1")
        self.assertIn("--RunAsDaemon", command)

    def test_start_missing_binary_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(data_dir=tmp, which=lambda name: None)
            with self.assertRaises(tor_backend.TorNotFoundError):
                backend.start()

    def test_start_launches_and_waits(self):
        popen = mock.Mock()
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(
                data_dir=tmp, tor_binary="/usr/bin/tor", popen=popen
            )
            with mock.patch.object(backend, "wait_until_ready", return_value=99) as wait:
                with mock.patch.object(backend, "verify_us_exit", return_value=geo.GeoInfo(ip="1.1.1.1")) as verify:
                    status = backend.start(timeout=5)
        popen.assert_called_once()
        wait.assert_called_once()
        verify.assert_called_once()
        self.assertFalse(status.running)  # no pid file was written by the fake

    def test_start_without_wait_skips_readiness(self):
        popen = mock.Mock()
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(
                data_dir=tmp, tor_binary="/usr/bin/tor", popen=popen
            )
            with mock.patch.object(backend, "wait_until_ready") as wait:
                backend.start(wait=False)
        wait.assert_not_called()

    def test_start_popen_file_not_found(self):
        popen = mock.Mock(side_effect=FileNotFoundError("no tor"))
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(
                data_dir=tmp, tor_binary="/usr/bin/tor", popen=popen
            )
            with self.assertRaises(tor_backend.TorNotFoundError):
                backend.start(wait=False)

    def test_stop_terminates_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(data_dir=tmp, which=lambda name: None)
            backend.pid_file.write_text("1234", encoding="utf-8")
            with mock.patch.object(tor_backend, "_pid_alive", side_effect=[True, True, False]):
                with mock.patch.object(tor_backend, "_process_name", return_value="tor"):
                    with mock.patch.object(tor_backend.os, "kill") as kill:
                        self.assertTrue(backend.stop())
            kill.assert_called_once_with(1234, signal.SIGTERM)
            self.assertFalse(backend.pid_file.exists())

    def test_stop_without_pid_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(data_dir=tmp, which=lambda name: None)
            self.assertFalse(backend.stop())

    def test_stop_timeout_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(data_dir=tmp, which=lambda name: None)
            backend.pid_file.write_text("1234", encoding="utf-8")
            with mock.patch.object(tor_backend, "_pid_alive", return_value=True):
                with mock.patch.object(tor_backend, "_process_name", return_value="tor"):
                    with mock.patch.object(tor_backend.os, "kill"):
                        with self.assertRaises(tor_backend.TorError):
                            backend.stop(timeout=0)

    def test_verify_us_exit_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(
                data_dir=tmp,
                which=lambda name: None,
                geo_check=lambda url: geo.GeoInfo(ip="1.1.1.1", country_code="US"),
            )
            info = backend.verify_us_exit(timeout=1)
        self.assertTrue(info.is_us)

    def test_verify_us_exit_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(
                data_dir=tmp,
                which=lambda name: None,
                geo_check=lambda url: geo.GeoInfo(ip="1.1.1.1", country_code="JP"),
            )
            with self.assertRaises(tor_backend.TorExitError):
                backend.verify_us_exit(timeout=0)


# ---------------------------------------------------------------------------
# system_proxy
# ---------------------------------------------------------------------------


ROUTE_OUTPUT = "   route to: default\ninterface: en0\n"
SERVICES_OUTPUT = (
    "An asterisk (*) denotes that a network service is disabled.\n"
    "Wi-Fi\n"
    "Thunderbolt Bridge\n"
)
ORDER_OUTPUT = (
    "An asterisk (*) denotes that a network service is disabled.\n"
    "(1) Wi-Fi\n"
    "(Hardware Port: Wi-Fi, Device: en0)\n"
    "(2) Thunderbolt Bridge\n"
    "(Hardware Port: Thunderbolt Bridge, Device: bridge0)\n"
)
PROXY_ON = "Enabled: Yes\nServer: 127.0.0.1\nPort: 8080\nAuthenticated Proxy Enabled: 0\n"
PROXY_OFF = "Enabled: No\nServer: 0.0.0.0\nPort: 0\nAuthenticated Proxy Enabled: 0\n"


def system_executor(proxy_web: str = PROXY_ON, proxy_secure: str = PROXY_ON) -> FakeExecutor:
    def handler(command):
        if command[0] == system_proxy.ROUTE:
            return (ROUTE_OUTPUT, 0)
        if "-listallnetworkservices" in command:
            return (SERVICES_OUTPUT, 0)
        if "-listnetworkserviceorder" in command:
            return (ORDER_OUTPUT, 0)
        if "-getwebproxy" in command:
            return (proxy_web, 0)
        if "-getsecurewebproxy" in command:
            return (proxy_secure, 0)
        return ("", 0)

    return FakeExecutor(handler)


class TestSystemProxy(unittest.TestCase):
    def test_get_active_service_matches_default_interface(self):
        executor = system_executor()
        self.assertEqual(system_proxy.get_active_service(executor=executor), "Wi-Fi")
        self.assertIn([system_proxy.ROUTE, "-n", "get", "default"], executor.calls)

    def test_get_active_service_falls_back_to_first_enabled(self):
        def handler(command):
            if command[0] == system_proxy.ROUTE:
                return ("", 0)
            if "-listallnetworkservices" in command:
                return ("Wi-Fi\nEthernet\n", 0)
            if "-listnetworkserviceorder" in command:
                return ("", 0)
            return ("", 0)

        executor = FakeExecutor(handler)
        self.assertEqual(system_proxy.get_active_service(executor=executor), "Wi-Fi")

    def test_get_active_service_vpn_interface_falls_back_to_active_physical(self):
        def handler(command):
            if command[0] == system_proxy.ROUTE:
                return ("   route to: default\ninterface: utun0\n", 0)
            if "-listallnetworkservices" in command:
                return ("Wi-Fi\nUSB 10/100 LAN\n", 0)
            if "-listnetworkserviceorder" in command:
                return (
                    "(1) USB 10/100 LAN\n"
                    "(Hardware Port: USB 10/100 LAN, Device: en5)\n"
                    "(2) Wi-Fi\n"
                    "(Hardware Port: Wi-Fi, Device: en0)\n"
                    "(3) Ethernet\n"
                    "(Hardware Port: Ethernet, Device: en7)\n",
                    0,
                )
            if command[0] == "ifconfig":
                if command[1] == "en0":
                    return ("en0: flags=8863<UP>\n\tstatus: active\n", 0)
                if command[1] == "en7":
                    return ("en7: flags=8863<UP>\n\tinet 192.168.1.20 netmask 0xffffff00\n", 0)
                return ("en5: flags=8863<UP>\n\tstatus: inactive\n", 0)
            return ("", 0)

        executor = FakeExecutor(handler)
        self.assertEqual(system_proxy.get_active_service(executor=executor), "Wi-Fi")
        self.assertIn(["ifconfig", "en5"], executor.calls)
        self.assertIn(["ifconfig", "en0"], executor.calls)

    def test_get_active_service_vpn_interface_without_carrier_uses_first_enabled(self):
        def handler(command):
            if command[0] == system_proxy.ROUTE:
                return ("interface: utun7\n", 0)
            if "-listallnetworkservices" in command:
                return ("Wi-Fi\nEthernet\n", 0)
            if "-listnetworkserviceorder" in command:
                return (
                    "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n"
                    "(2) Ethernet\n(Hardware Port: Ethernet, Device: en1)\n",
                    0,
                )
            return ("", 0)

        executor = FakeExecutor(handler)
        self.assertEqual(system_proxy.get_active_service(executor=executor), "Wi-Fi")

    def test_get_active_service_without_services_raises(self):
        executor = FakeExecutor(lambda command: ("", 0))
        with self.assertRaises(system_proxy.SystemProxyError):
            system_proxy.get_active_service(executor=executor)

    def test_parse_proxy_output(self):
        parsed = system_proxy._parse_proxy_output(PROXY_ON)
        self.assertTrue(parsed["enabled"])
        self.assertEqual(parsed["server"], "127.0.0.1")
        self.assertEqual(parsed["port"], 8080)
        off = system_proxy._parse_proxy_output(PROXY_OFF)
        self.assertFalse(off["enabled"])

    def test_get_system_proxy_status(self):
        executor = system_executor()
        status = system_proxy.get_system_proxy_status(service="Wi-Fi", executor=executor)
        self.assertEqual(status["service"], "Wi-Fi")
        self.assertTrue(status["web"]["enabled"])
        self.assertTrue(status["secure_web"]["enabled"])
        self.assertTrue(system_proxy.is_system_proxy_enabled(service="Wi-Fi", executor=executor))

    def test_enable_system_proxy_issues_commands(self):
        executor = system_executor()
        status = system_proxy.enable_system_proxy(
            host="127.0.0.1", port=9090, service="Wi-Fi", executor=executor
        )
        self.assertEqual(status["service"], "Wi-Fi")
        self.assertIn(
            [system_proxy.NETWORK_SETUP, "-setwebproxy", "Wi-Fi", "127.0.0.1", "9090"],
            executor.calls,
        )
        self.assertIn(
            [system_proxy.NETWORK_SETUP, "-setsecurewebproxy", "Wi-Fi", "127.0.0.1", "9090"],
            executor.calls,
        )
        self.assertIn(
            [system_proxy.NETWORK_SETUP, "-setwebproxystate", "Wi-Fi", "on"],
            executor.calls,
        )
        self.assertIn(
            [system_proxy.NETWORK_SETUP, "-setsecurewebproxystate", "Wi-Fi", "on"],
            executor.calls,
        )

    def test_enable_system_proxy_autodetects_service(self):
        executor = system_executor()
        status = system_proxy.enable_system_proxy(executor=executor)
        self.assertEqual(status["service"], "Wi-Fi")

    def test_enable_system_proxy_validates_port(self):
        executor = system_executor()
        with self.assertRaises(system_proxy.SystemProxyError):
            system_proxy.enable_system_proxy(port=0, service="Wi-Fi", executor=executor)
        with self.assertRaises(system_proxy.SystemProxyError):
            system_proxy.enable_system_proxy(port="nope", service="Wi-Fi", executor=executor)

    def test_enable_system_proxy_requires_host(self):
        with self.assertRaises(system_proxy.SystemProxyError):
            system_proxy.enable_system_proxy(host="", service="Wi-Fi", executor=system_executor())

    def test_disable_system_proxy_issues_commands(self):
        executor = system_executor(proxy_web=PROXY_OFF, proxy_secure=PROXY_OFF)
        status = system_proxy.disable_system_proxy(service="Wi-Fi", executor=executor)
        self.assertFalse(status["web"]["enabled"])
        self.assertIn(
            [system_proxy.NETWORK_SETUP, "-setwebproxystate", "Wi-Fi", "off"],
            executor.calls,
        )
        self.assertIn(
            [system_proxy.NETWORK_SETUP, "-setsecurewebproxystate", "Wi-Fi", "off"],
            executor.calls,
        )

    def test_command_failure_raises(self):
        def handler(command):
            if "-setwebproxy" in command:
                return ("", 1)
            return ("", 0)

        executor = FakeExecutor(handler)
        executor = FakeExecutor(
            lambda command: ("denied", 1) if "-setwebproxy" in command else ("", 0)
        )
        with self.assertRaises(system_proxy.SystemProxyError) as caught:
            system_proxy.enable_system_proxy(service="Wi-Fi", executor=executor)
        self.assertIn("denied", str(caught.exception))

    def test_unsupported_platform(self):
        with mock.patch.object(system_proxy.sys, "platform", "linux"):
            with self.assertRaises(system_proxy.UnsupportedPlatformError):
                system_proxy.get_active_service()


# ---------------------------------------------------------------------------
# pool
# ---------------------------------------------------------------------------


class TestProxyParsing(unittest.TestCase):
    def test_parse_proxy_line_variants(self):
        plain = pool_module.parse_proxy_line("1.2.3.4:8080", source="test")
        self.assertEqual(plain.key, ("1.2.3.4", 8080))
        self.assertEqual(plain.source, "test")

        with_scheme = pool_module.parse_proxy_line("http://user:pass@1.2.3.4:3128")
        self.assertEqual(with_scheme.key, ("1.2.3.4", 3128))

        ipv6 = pool_module.parse_proxy_line("[2001:db8::10]:8080")
        self.assertIsNone(ipv6)  # documentation range is not global
        ipv6 = pool_module.parse_proxy_line("[2606:4700::1111]:8080")
        self.assertEqual(ipv6.host, "2606:4700::1111")
        mapped = pool_module.parse_proxy_line("[::ffff:1.2.3.4]:8080")
        self.assertEqual(mapped.host, "1.2.3.4")

    def test_parse_proxy_line_rejects_invalid(self):
        for line in ("", "   ", "# comment", "1.2.3.4", "1.2.3.4:0", "1.2.3.4:99999", "host:port"):
            self.assertIsNone(pool_module.parse_proxy_line(line), line)

    def test_parse_proxy_line_drops_internal_hosts(self):
        # A poisoned list must not point the health probe at this host or LAN.
        for line in (
            "127.0.0.1:9051", "[::1]:8080", "[::ffff:127.0.0.1]:80", "10.0.0.5:80",
            "172.16.4.4:3128", "192.168.1.1:443", "169.254.169.254:80", "100.64.0.1:80",
            "0.0.0.0:80", "224.0.0.1:80", "255.255.255.255:80", "240.0.0.1:80",
            "[fe80::1]:80", "[fc00::1]:80", "203.0.113.9:80", "proxy.example.com:8080",
            "localhost:8080", "127.1:80", "0x7f000001:80",
        ):
            self.assertIsNone(pool_module.parse_proxy_line(line), line)
        self.assertEqual(pool_module.public_proxy_host("8.8.8.8"), "8.8.8.8")
        self.assertIsNone(pool_module.public_proxy_host("evil.test"))
        # Key lookups of proxies already in the pool are not filtered.
        self.assertEqual(pool_module._proxy_key("10.0.0.1:80"), ("10.0.0.1", 80))

    def test_fetch_monosans_drops_internal_hosts(self):
        payload = json.dumps([
            {"protocol": "http", "host": "127.0.0.1", "port": 9051,
             "geolocation": {"country": {"iso_code": "US"}}},
            {"protocol": "http", "host": "169.254.169.254", "port": 80,
             "geolocation": {"country": {"iso_code": "US"}}},
            {"protocol": "http", "host": "8.8.4.4", "port": 3128,
             "geolocation": {"country": {"iso_code": "US"}}},
        ])
        proxies = pool_module.fetch_monosans(fetcher=lambda url, timeout: payload)
        self.assertEqual([proxy.address for proxy in proxies], ["8.8.4.4:3128"])
        geonode = json.dumps({"data": [{"ip": "192.168.0.9", "port": "80"}, {"ip": "9.9.9.9", "port": "80"}]})
        proxies = pool_module.fetch_geonode(fetcher=lambda url, timeout: geonode)
        self.assertEqual([proxy.address for proxy in proxies], ["9.9.9.9:80"])

    def test_parse_proxy_lines(self):
        proxies = pool_module.parse_proxy_lines("1.1.1.1:80\n# c\n\n2.2.2.2:81\n")
        self.assertEqual([proxy.address for proxy in proxies], ["1.1.1.1:80", "2.2.2.2:81"])

    def test_dedupe_keeps_first_occurrence(self):
        first = pool_module.Proxy("1.1.1.1", 80, source="a")
        duplicate = pool_module.Proxy("1.1.1.1", 80, source="b")
        other = pool_module.Proxy("2.2.2.2", 80, source="c")
        result = pool_module.dedupe([first, duplicate, other])
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0].source, "a")

    def test_proxy_helpers(self):
        proxy = pool_module.Proxy("1.2.3.4", 8080)
        self.assertEqual(proxy.address, "1.2.3.4:8080")
        self.assertEqual(proxy.url, "http://1.2.3.4:8080")
        self.assertEqual(str(proxy), "1.2.3.4:8080")
        self.assertEqual(proxy.to_dict()["port"], 8080)


class TestProxyFetchers(unittest.TestCase):
    def test_fetch_monosans_filters_http_us(self):
        payload = json.dumps(
            [
                {
                    "protocol": "http",
                    "host": "1.1.1.1",
                    "port": 8080,
                    "geolocation": {"country": {"iso_code": "US"}},
                },
                {
                    "protocol": "HTTP",
                    "host": "2.2.2.2",
                    "port": 3128,
                    "geolocation": {"country": {"iso_code": "US"}},
                },
                {
                    "protocol": "socks5",
                    "host": "3.3.3.3",
                    "port": 1080,
                    "geolocation": {"country": {"iso_code": "US"}},
                },
                {
                    "protocol": "socks4",
                    "host": "3.3.3.4",
                    "port": 1080,
                    "geolocation": {"country": {"iso_code": "US"}},
                },
                {
                    "protocol": "http",
                    "host": "4.4.4.4",
                    "port": 8000,
                    "geolocation": {"country": {"iso_code": "SG"}},
                },
                {
                    "protocol": "http",
                    "host": "5.5.5.5",
                    "port": 8001,
                    "geolocation": {"country": {"iso_code": "JP"}},
                },
                {"protocol": "http", "host": "6.6.6.6", "port": 8002},
                "not-a-dict",
                {
                    "protocol": "http",
                    "host": "7.7.7.7",
                    "port": "bad",
                    "geolocation": {"country": {"iso_code": "US"}},
                },
            ]
        )
        requested = []

        def fetcher(url, timeout):
            requested.append(url)
            return payload

        proxies = pool_module.fetch_monosans(fetcher=fetcher)
        self.assertEqual(
            [proxy.address for proxy in proxies], ["1.1.1.1:8080", "2.2.2.2:3128"]
        )
        self.assertTrue(all(proxy.source == "monosans" for proxy in proxies))
        self.assertEqual(requested, [pool_module.MONOSANS_JSON_URL])

    def test_fetch_monosans_rejects_invalid_payload(self):
        for payload in ("not json", json.dumps({"proxies": []})):
            with self.assertRaises(RuntimeError) as caught:
                pool_module.fetch_monosans(
                    fetcher=lambda url, timeout, value=payload: value
                )
            self.assertIn("invalid payload", str(caught.exception))


class TestProxyPool(unittest.TestCase):
    def test_latency_sorting_and_round_robin(self):
        pool = pool_module.ProxyPool()
        slow = pool_module.Proxy("3.3.3.3", 80, latency=0.9)
        fast = pool_module.Proxy("1.1.1.1", 80, latency=0.1)
        unknown = pool_module.Proxy("2.2.2.2", 80)
        pool._proxies = [slow, unknown, fast]
        self.assertEqual(pool.size(), 3)
        # Known latencies sort first; unknown latency falls back to 99s.
        self.assertEqual([proxy.host for proxy in pool.list_proxies()], ["1.1.1.1", "3.3.3.3", "2.2.2.2"])
        self.assertEqual(pool.get_proxy().host, "1.1.1.1")
        self.assertEqual(pool.get_proxy().host, "3.3.3.3")
        self.assertEqual(pool.get_proxy().host, "2.2.2.2")
        self.assertEqual(pool.get_proxy().host, "1.1.1.1")

    def test_mark_failed_keeps_proxy_until_threshold(self):
        pool = pool_module.ProxyPool()
        proxy = pool_module.Proxy("1.1.1.1", 80, latency=0.2)
        pool._proxies = [proxy]

        pool.mark_failed(proxy)
        self.assertEqual(pool.size(), 1)
        self.assertEqual(proxy.failures, 1)
        self.assertNotIn(proxy.key, pool._dead)

        pool.mark_failed(proxy)
        self.assertEqual(pool.size(), 1)
        self.assertEqual(proxy.failures, 2)
        self.assertNotIn(proxy.key, pool._dead)

        pool.mark_failed(proxy)
        self.assertEqual(pool.size(), 0)
        self.assertIsNone(pool.get_proxy())
        self.assertEqual(proxy.failures, 3)
        self.assertIn(proxy.key, pool._dead)

    def test_max_failures_is_configurable(self):
        pool = pool_module.ProxyPool(max_failures=1)
        proxy = pool_module.Proxy("1.1.1.1", 80, latency=0.2)
        pool._proxies = [proxy]
        pool.mark_failed(proxy)
        self.assertEqual(pool.size(), 0)
        self.assertEqual(proxy.failures, 1)
        self.assertIn(proxy.key, pool._dead)

    def test_max_failures_is_at_least_one(self):
        self.assertEqual(pool_module.ProxyPool(max_failures=0).max_failures, 1)
        self.assertEqual(pool_module.ProxyPool(max_failures=-4).max_failures, 1)

    def test_failures_outrank_latency(self):
        pool = pool_module.ProxyPool()
        stale = pool_module.Proxy("1.1.1.1", 80, latency=0.1, failures=1)
        fresh = pool_module.Proxy("2.2.2.2", 80, latency=0.5)
        pool._proxies = [stale, fresh]
        self.assertEqual(
            [proxy.host for proxy in pool.list_proxies()], ["2.2.2.2", "1.1.1.1"]
        )
        self.assertEqual(pool.get_proxy().host, "2.2.2.2")

    def test_candidates_caps(self):
        pool = pool_module.ProxyPool()
        pool._proxies = [pool_module.Proxy(f"1.1.1.{i}", 80, latency=i / 10) for i in range(1, 6)]
        self.assertEqual(len(pool.candidates(3)), 3)

    def test_refresh_sync_wraps_async_refresh(self):
        pool = pool_module.ProxyPool()
        with mock.patch.object(pool, "refresh", new=mock.AsyncMock(return_value=4)):
            self.assertEqual(pool.refresh_sync(), 4)


class TestProxyPoolAsync(unittest.IsolatedAsyncioTestCase):
    async def test_refresh_collects_dedupes_and_filters(self):
        def source_one(timeout, fetcher):
            return [
                pool_module.Proxy("1.1.1.1", 80),
                pool_module.Proxy("2.2.2.2", 81),
            ]

        def source_two(timeout, fetcher):
            return [
                pool_module.Proxy("1.1.1.1", 80),  # duplicate
                pool_module.Proxy("3.3.3.3", 82),
            ]

        async def fake_check(proxy, timeout=2.5, target=None):
            proxy.latency = {"1.1.1.1": 0.3, "2.2.2.2": 0.1, "3.3.3.3": 0.9}.get(proxy.host)
            return proxy.host != "3.3.3.3"

        pool = pool_module.ProxyPool(sources=(source_one, source_two), max_proxies=10)
        with mock.patch.object(pool_module, "check_proxy", fake_check):
            count = await pool.refresh()
        self.assertEqual(count, 2)
        self.assertEqual([proxy.host for proxy in pool.list_proxies()], ["2.2.2.2", "1.1.1.1"])

    async def test_refresh_records_source_errors(self):
        def good(timeout, fetcher):
            return [pool_module.Proxy("1.1.1.1", 80)]

        def broken(timeout, fetcher):
            raise RuntimeError("offline")

        async def always_ok(proxy, timeout=2.5, target=None):
            proxy.latency = 0.1
            return True

        pool = pool_module.ProxyPool(sources=(good, broken), max_proxies=5)
        with mock.patch.object(pool_module, "check_proxy", always_ok):
            count = await pool.refresh()
        self.assertEqual(count, 1)
        self.assertEqual(len(pool.last_errors), 1)
        self.assertIn("offline", pool.last_errors[0])

    async def test_ensure_ready_empty_pool_bypasses_normal_interval(self):
        pool = pool_module.ProxyPool(min_refresh_interval=30.0)
        now = time.monotonic()
        pool._last_attempt = now - 10.0  # still inside the 30s interval
        pool._last_refresh = now - 6.0  # past the 5s empty-pool cooldown
        refresh = mock.AsyncMock(return_value=3)
        with mock.patch.object(pool, "refresh", new=refresh):
            self.assertEqual(await pool.ensure_ready(), 3)
        refresh.assert_awaited_once()

    async def test_ensure_ready_empty_pool_respects_cooldown(self):
        pool = pool_module.ProxyPool()
        now = time.monotonic()
        pool._last_attempt = now - 1.0
        pool._last_refresh = now - 1.0  # inside the 5s cooldown
        refresh = mock.AsyncMock(return_value=3)
        with mock.patch.object(pool, "refresh", new=refresh):
            self.assertEqual(await pool.ensure_ready(), 0)
        refresh.assert_not_awaited()

    async def test_ensure_ready_partial_pool_respects_normal_interval(self):
        pool = pool_module.ProxyPool(min_refresh_interval=30.0)
        pool._proxies = [pool_module.Proxy("1.1.1.1", 80, latency=0.1)]
        pool._last_attempt = time.monotonic() - 1.0
        refresh = mock.AsyncMock(return_value=5)
        with mock.patch.object(pool, "refresh", new=refresh):
            self.assertEqual(await pool.ensure_ready(min_size=5), 1)
        refresh.assert_not_awaited()

    async def test_check_proxy_success_and_failure(self):
        writer = FakeWriter()

        async def fake_open(host, port):
            return make_stream_reader(b"HTTP/1.1 200 Connection Established\r\n\r\n"), writer

        proxy = pool_module.Proxy("1.1.1.1", 80)
        with mock.patch.object(pool_module.asyncio, "open_connection", fake_open):
            self.assertTrue(await pool_module.check_proxy(proxy, timeout=1))
        self.assertIsNotNone(proxy.latency)
        self.assertIn(b"CONNECT", bytes(writer.data))

        async def reject(host, port):
            return make_stream_reader(b"HTTP/1.1 403 Forbidden\r\n\r\n"), FakeWriter()

        with mock.patch.object(pool_module.asyncio, "open_connection", reject):
            self.assertFalse(await pool_module.check_proxy(pool_module.Proxy("1.1.1.1", 80), timeout=1))

    async def test_check_proxy_connection_error(self):
        async def failing_open(host, port):
            raise OSError("refused")

        with mock.patch.object(pool_module.asyncio, "open_connection", failing_open):
            self.assertFalse(await pool_module.check_proxy(pool_module.Proxy("1.1.1.1", 80), timeout=1))


# ---------------------------------------------------------------------------
# server
# ---------------------------------------------------------------------------


class FakeListenServer:
    def __init__(self, port: int = 4321) -> None:
        self.sockets = [SimpleNamespace(getsockname=lambda: ("127.0.0.1", port))]
        self.closed = False

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


class TestServerHelpers(unittest.TestCase):
    def test_parse_request(self):
        request = server_module._parse_request(
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Test: 1\r\n\r\n"
        )
        self.assertEqual(request.method, "GET")
        self.assertEqual(request.target, "http://example.com/")
        self.assertEqual(request.headers.get("host"), "example.com")
        self.assertEqual(request.headers.get("x-test"), "1")
        self.assertFalse(request.is_connect)

    def test_parse_connect_request(self):
        request = server_module._parse_request(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
        self.assertTrue(request.is_connect)
        self.assertEqual(request.target, "example.com:443")

    def test_state_read_and_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proxy.state"
            self.assertEqual(server_module.read_state(path), {})
            path.write_text(json.dumps({"pid": 1, "port": 8080}), encoding="utf-8")
            self.assertEqual(server_module.read_state(path)["pid"], 1)
            server_module.clear_state(path)
            self.assertFalse(path.exists())
            server_module.clear_state(path)  # idempotent

    def test_read_state_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proxy.state"
            path.write_text("{not json", encoding="utf-8")
            self.assertEqual(server_module.read_state(path), {})
            path.write_text("[1, 2]", encoding="utf-8")
            self.assertEqual(server_module.read_state(path), {})


class TestServerAsync(unittest.IsolatedAsyncioTestCase):
    async def test_start_writes_state_and_close_clears(self):
        with tempfile.TemporaryDirectory() as tmp:
            listen = FakeListenServer(port=4321)
            server = server_module.USProxyServer(
                port=0, mode="direct", state_dir=tmp
            )
            with mock.patch.object(
                server_module.asyncio, "start_server", new=mock.AsyncMock(return_value=listen)
            ):
                await server.start()
            state = server_module.read_state(server.state_file)
            self.assertEqual(state["pid"], os.getpid())
            self.assertEqual(state["port"], 4321)
            self.assertEqual(state["mode"], "direct")
            await server.close()
            self.assertFalse(server.state_file.exists())
            self.assertTrue(listen.closed)

    async def test_port_in_use_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            server = server_module.USProxyServer(port=8080, mode="direct", state_dir=tmp)
            with mock.patch.object(
                server_module.asyncio,
                "start_server",
                new=mock.AsyncMock(side_effect=OSError(errno.EADDRINUSE, "in use")),
            ):
                with self.assertRaises(server_module.PortInUseError):
                    await server.start()

    async def test_other_bind_error_raises_proxy_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            server = server_module.USProxyServer(port=80, mode="direct", state_dir=tmp)
            with mock.patch.object(
                server_module.asyncio,
                "start_server",
                new=mock.AsyncMock(side_effect=OSError(errno.EACCES, "denied")),
            ):
                with self.assertRaises(server_module.ProxyServerError) as caught:
                    await server.start()
        self.assertNotIsInstance(caught.exception, server_module.PortInUseError)

    async def test_http_forward_relays_request_and_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            server = server_module.USProxyServer(mode="direct", state_dir=tmp)
            up_reader = make_stream_reader(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
            )
            up_writer = FakeWriter()
            request = server_module._parse_request(
                b"POST http://example.com/page?q=1 HTTP/1.1\r\n"
                b"Host: example.com\r\nContent-Length: 3\r\n\r\n"
            )
            client_reader = make_stream_reader(b"abc")
            client_writer = FakeWriter()
            with mock.patch.object(
                server,
                "_open_upstream",
                new=mock.AsyncMock(return_value=(up_reader, up_writer)),
            ):
                await server._handle_http(request, client_reader, client_writer)

        written = bytes(up_writer.data)
        self.assertTrue(written.startswith(b"POST /page?q=1 HTTP/1.1\r\n"))
        self.assertIn(b"Connection: close", written)
        self.assertTrue(written.endswith(b"\r\n\r\nabc"))
        self.assertIn(b"HTTP/1.1 200 OK", bytes(client_writer.data))
        self.assertIn(b"hello", bytes(client_writer.data))

    async def test_connect_fails_over_before_announcing_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            pool = pool_module.ProxyPool()
            proxy = pool_module.Proxy("1.1.1.1", 3128, latency=0.2)
            backup = pool_module.Proxy("2.2.2.2", 3128, latency=0.4)
            pool._proxies = [proxy, backup]
            server = server_module.USProxyServer(mode="pool", pool=pool, state_dir=tmp)
            up_reader = make_stream_reader(b"")
            up_writer = FakeWriter()
            request = server_module._parse_request(
                b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
            )
            client_writer = FakeWriter()
            client_reader = make_stream_reader(b"")
            with mock.patch.object(
                server,
                "_open_upstream",
                new=mock.AsyncMock(
                    side_effect=[
                        server_module.UpstreamError("dead proxy"),
                        (up_reader, up_writer),
                    ]
                ),
            ):
                await server._handle_connect(
                    request, "example.com", 443, client_reader, client_writer
                )
        self.assertIn(b"200 Connection Established", bytes(client_writer.data))
        # The first proxy failed once and stays as a one-failure fallback; the
        # backup delivered the tunnel.
        self.assertEqual(pool.size(), 2)
        self.assertEqual(proxy.failures, 1)
        self.assertIn(proxy.key, [candidate.key for candidate in pool.list_proxies()])
        self.assertNotIn(proxy.key, pool._dead)

    async def test_connect_without_upstream_returns_502(self):
        with tempfile.TemporaryDirectory() as tmp:
            server = server_module.USProxyServer(mode="tor", tor=None, state_dir=tmp)
            request = server_module._parse_request(
                b"CONNECT example.com:443 HTTP/1.1\r\n\r\n"
            )
            client_writer = FakeWriter()
            await server._handle_connect(
                request, "example.com", 443, make_stream_reader(b""), client_writer
            )
        output = bytes(client_writer.data)
        self.assertIn(b"502 Bad Gateway", output)
        self.assertIn(b"Tor is not running", output)

    async def test_http_target_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            server = server_module.USProxyServer(mode="direct", state_dir=tmp)
        absolute = server_module._parse_request(
            b"GET http://example.com/a?b=1 HTTP/1.1\r\n\r\n"
        )
        self.assertEqual(server._http_target(absolute), ("example.com", 80, "/a?b=1"))
        relative = server_module._parse_request(
            b"GET /path HTTP/1.1\r\nHost: example.com:8080\r\n\r\n"
        )
        self.assertEqual(server._http_target(relative), ("example.com", 8080, "/path"))
        with self.assertRaises(ValueError):
            server._http_target(server_module._parse_request(b"GET / HTTP/1.1\r\n\r\n"))
        with self.assertRaises(ValueError):
            server._http_target(
                server_module._parse_request(b"GET https://example.com/ HTTP/1.1\r\n\r\n")
            )

    async def test_socks5_connect_success(self):
        writer = FakeWriter()
        reader = make_stream_reader(
            b"\x05\x00"  # no auth
            b"\x05\x00\x00\x01"  # success, IPv4
            b"\x7f\x00\x00\x01"  # bound address
            b"\x1f\x90"  # bound port
        )

        async def fake_open(host, port):
            return reader, writer

        with mock.patch.object(server_module.asyncio, "open_connection", fake_open):
            got_reader, got_writer = await server_module.socks5_connect(
                "127.0.0.1", 9050, "example.com", 443, timeout=1
            )
        self.assertIs(got_reader, reader)
        self.assertIs(got_writer, writer)
        payload = bytes(writer.data)
        self.assertTrue(payload.startswith(b"\x05\x01\x00"))
        self.assertIn(b"\x03\x0bexample.com", payload)

    async def test_socks5_connect_rejects_authentication(self):
        async def fake_open(host, port):
            return make_stream_reader(b"\x05\x02"), FakeWriter()

        with mock.patch.object(server_module.asyncio, "open_connection", fake_open):
            with self.assertRaises(server_module.Socks5Error):
                await server_module.socks5_connect("127.0.0.1", 9050, "example.com", 443, timeout=1)

    async def test_socks5_connect_maps_reply_code(self):
        async def fake_open(host, port):
            return make_stream_reader(b"\x05\x00\x05\x05\x00\x01"), FakeWriter()

        with mock.patch.object(server_module.asyncio, "open_connection", fake_open):
            with self.assertRaises(server_module.Socks5Error) as caught:
                await server_module.socks5_connect("127.0.0.1", 9050, "example.com", 443, timeout=1)
        self.assertIn("refused", str(caught.exception))


# ---------------------------------------------------------------------------
# cli
# ---------------------------------------------------------------------------


class TestCliParsing(unittest.TestCase):
    def setUp(self):
        self.parser = cli.build_parser()

    def test_invalid_mode_rejected(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                self.parser.parse_args(["start", "--mode", "nope"])

    def test_command_defaults_and_flags(self):
        start = self.parser.parse_args(["start"])
        self.assertEqual((start.host, start.port, start.mode, start.daemon, start.pool_size),
                         ("127.0.0.1", 8080, "auto", False, 10))
        self.assertIs(start.func, cli._cmd_start)

        custom = self.parser.parse_args(
            ["start", "--host", "0.0.0.0", "--port", "9090", "--mode", "pool", "--daemon", "--pool-size", "5"]
        )
        self.assertEqual((custom.host, custom.port, custom.mode, custom.daemon, custom.pool_size),
                         ("0.0.0.0", 9090, "pool", True, 5))

        self.assertEqual(self.parser.parse_args(["stop"]).timeout, cli.STOP_TIMEOUT)
        self.assertIsNone(self.parser.parse_args(["test"]).proxy)
        self.assertEqual(
            self.parser.parse_args(["test", "--proxy", "http://127.0.0.1:9090"]).proxy,
            "http://127.0.0.1:9090",
        )
        self.assertEqual((self.parser.parse_args(["vpn", "start"]).servers,
                          self.parser.parse_args(["vpn", "start"]).index,
                          self.parser.parse_args(["vpn", "rotate"]).servers),
                         (8, 0, 8))
        for argv, func in (
            (["status"], cli._cmd_status),
            (["pool", "list", "--limit", "5"], cli._cmd_pool_list),
            (["pool", "refresh"], cli._cmd_pool_refresh),
            (["vpngate", "list", "--limit", "3"], cli._cmd_vpngate_list),
            (["vpngate", "export", "--index", "2", "--output", "x.ovpn"], cli._cmd_vpngate_export),
            (["mac", "on", "--port", "9090", "--service", "Wi-Fi"], cli._cmd_mac_on),
            (["mac", "off"], cli._cmd_mac_off),
            (["mac", "status", "--service", "Wi-Fi"], cli._cmd_mac_status),
            (["tor", "start", "--timeout", "10"], cli._cmd_tor_start),
            (["tor", "stop"], cli._cmd_tor_stop),
            (["tor", "status"], cli._cmd_tor_status),
            (["vpn", "list", "--limit", "3"], cli._cmd_vpn_list),
            (["vpn", "start", "--servers", "2", "--index", "1"], cli._cmd_vpn_start),
            (["vpn", "stop"], cli._cmd_vpn_stop),
            (["vpn", "status"], cli._cmd_vpn_status),
            (["vpn", "rotate", "--servers", "6"], cli._cmd_vpn_rotate),
        ):
            with self.subTest(argv=argv):
                self.assertIs(self.parser.parse_args(argv).func, func)

    def test_help_and_version_exit_cleanly(self):
        for argv, needle in (
            (["--help"], "usage: us-proxy"),
            (["vpn", "--help"], "rotate"),
            (["--version"], ""),
        ):
            with self.subTest(argv=argv):
                with redirect_stdout(io.StringIO()) as stdout:
                    with self.assertRaises(SystemExit) as caught:
                        self.parser.parse_args(argv)
                self.assertEqual(caught.exception.code, 0)
                if needle:
                    self.assertIn(needle, stdout.getvalue())


class TestCliStartStop(unittest.TestCase):
    def test_start_foreground_runs_server(self):
        with mock.patch.object(cli, "run_server") as run_server:
            with mock.patch.object(cli, "_install_signal_handlers", return_value={}):
                with mock.patch.object(cli, "_restore_signal_handlers"):
                    with redirect_stdout(io.StringIO()):
                        code = cli.main(["start", "--mode", "direct", "--port", "9090"])
        self.assertEqual(code, 0)
        run_server.assert_called_once_with(
            host="127.0.0.1", port=9090, mode="direct", pool=None, tor=None
        )

    def test_start_foreground_builds_pool(self):
        fake_pool = SimpleNamespace()
        with mock.patch.object(cli, "ProxyPool", return_value=fake_pool) as pool_cls:
            with mock.patch.object(cli, "run_server") as run_server:
                with mock.patch.object(cli, "_install_signal_handlers", return_value={}):
                    with mock.patch.object(cli, "_restore_signal_handlers"):
                        with redirect_stdout(io.StringIO()):
                            code = cli.main(["start", "--mode", "pool", "--pool-size", "5"])
        self.assertEqual(code, 0)
        pool_cls.assert_called_once_with(max_proxies=5)
        self.assertIs(run_server.call_args.kwargs["pool"], fake_pool)

    def test_start_foreground_surfaces_port_in_use(self):
        with mock.patch.object(cli, "run_server", side_effect=server_module.PortInUseError("busy")):
            with mock.patch.object(cli, "_install_signal_handlers", return_value={}):
                with mock.patch.object(cli, "_restore_signal_handlers"):
                    with redirect_stdout(io.StringIO()):
                        with redirect_stderr(io.StringIO()) as stderr:
                            code = cli.main(["start", "--mode", "direct"])
        self.assertEqual(code, 1)
        self.assertIn("busy", stderr.getvalue())

    def test_start_daemon_spawns_background_process(self):
        state = {"pid": 4242, "host": "127.0.0.1", "port": 8080, "mode": "auto"}
        process = FakeProcess()
        with mock.patch.object(cli.subprocess, "Popen", return_value=process) as popen:
            with mock.patch.object(cli, "read_state", return_value={}):
                with mock.patch.object(cli, "_wait_for_state", return_value=state):
                    with redirect_stdout(io.StringIO()) as stdout:
                        code = cli.main(["start", "--daemon", "--pool-size", "5"])
        self.assertEqual(code, 0)
        command = popen.call_args.args[0]
        self.assertEqual(
            command,
            [
                cli.sys.executable,
                "-m",
                "us_proxy.cli",
                "start",
                "--host",
                "127.0.0.1",
                "--port",
                "8080",
                "--mode",
                "auto",
                "--pool-size",
                "5",
            ],
        )
        self.assertNotIn("--daemon", command)
        self.assertIn("4242", stdout.getvalue())

    def test_start_daemon_reports_timeout(self):
        with mock.patch.object(cli.subprocess, "Popen", return_value=FakeProcess()):
            with mock.patch.object(cli, "read_state", return_value={}):
                with mock.patch.object(cli, "_wait_for_state", return_value=None):
                    with redirect_stdout(io.StringIO()):
                        with redirect_stderr(io.StringIO()) as stderr:
                            code = cli.main(["start", "--daemon"])
        self.assertEqual(code, 1)
        self.assertIn("Timed out", stderr.getvalue())

    def test_start_daemon_detects_early_exit(self):
        with mock.patch.object(cli.subprocess, "Popen", return_value=FakeProcess(1)):
            with mock.patch.object(cli, "read_state", return_value={}):
                with mock.patch.object(cli, "_wait_for_state", return_value=None):
                    with redirect_stdout(io.StringIO()):
                        with redirect_stderr(io.StringIO()) as stderr:
                            code = cli.main(["start", "--daemon"])
        self.assertEqual(code, 1)
        self.assertIn("exited", stderr.getvalue())

    def test_start_daemon_refuses_when_running(self):
        state = {"pid": 7, "host": "127.0.0.1", "port": 8080, "mode": "auto"}
        with mock.patch.object(cli, "read_state", return_value=state):
            with mock.patch.object(cli, "_pid_is_alive", return_value=True):
                with mock.patch.object(cli, "_state_is_proxy", return_value=True):
                    with mock.patch.object(cli.subprocess, "Popen") as popen:
                        with redirect_stdout(io.StringIO()):
                            code = cli.main(["start", "--daemon"])
        self.assertEqual(code, 1)
        popen.assert_not_called()

    def test_start_daemon_clears_a_stale_state_file(self):
        # The recorded PID is alive but belongs to another process: the state
        # file is removed and a fresh daemon is launched.
        state = {"pid": 7, "host": "127.0.0.1", "port": 8080, "mode": "auto"}
        fresh = {"pid": 4242, "host": "127.0.0.1", "port": 8080, "mode": "auto"}
        with mock.patch.object(cli, "read_state", return_value=state):
            with mock.patch.object(cli, "_pid_is_alive", return_value=True):
                with mock.patch.object(cli, "_state_is_proxy", return_value=False):
                    with mock.patch.object(cli, "clear_state") as clear:
                        with mock.patch.object(cli.subprocess, "Popen", return_value=FakeProcess()) as popen:
                            with mock.patch.object(cli, "_wait_for_state", return_value=fresh):
                                with redirect_stdout(io.StringIO()):
                                    code = cli.main(["start", "--daemon"])
        self.assertEqual(code, 0)
        clear.assert_called_once()
        popen.assert_called_once()

    def test_stop_not_running(self):
        with mock.patch.object(cli, "read_state", return_value={}):
            with mock.patch.object(cli, "clear_state") as clear:
                with redirect_stdout(io.StringIO()) as stdout:
                    code = cli.main(["stop"])
        self.assertEqual(code, 0)
        clear.assert_called_once()
        self.assertIn("not running", stdout.getvalue())

    def test_stop_sends_sigterm_and_clears_state(self):
        with mock.patch.object(cli, "read_state", return_value={"pid": 1234}):
            with mock.patch.object(cli, "_pid_is_alive", return_value=True):
                with mock.patch.object(cli, "_state_is_proxy", return_value=True):
                    with mock.patch.object(cli, "_wait_for_exit", return_value=True):
                        with mock.patch.object(cli, "_signal_process") as kill:
                            with mock.patch.object(cli, "clear_state") as clear:
                                with redirect_stdout(io.StringIO()):
                                    code = cli.main(["stop"])
        self.assertEqual(code, 0)
        kill.assert_called_once_with(1234, signal.SIGTERM)
        clear.assert_called_once()

    def test_stop_escalates_to_sigkill(self):
        with mock.patch.object(cli, "read_state", return_value={"pid": 1234}):
            with mock.patch.object(cli, "_pid_is_alive", return_value=True):
                with mock.patch.object(cli, "_state_is_proxy", return_value=True):
                    with mock.patch.object(cli, "_wait_for_exit", return_value=False):
                        with mock.patch.object(cli, "_signal_process") as kill:
                            with mock.patch.object(cli, "clear_state"):
                                with redirect_stdout(io.StringIO()):
                                    with redirect_stderr(io.StringIO()):
                                        code = cli.main(["stop"])
        self.assertEqual(code, 0)
        self.assertEqual(kill.call_count, 2)
        self.assertEqual(kill.call_args_list[0].args, (1234, signal.SIGTERM))
        self.assertEqual(kill.call_args_list[1].args, (1234, signal.SIGKILL))

    def test_stop_handles_dying_process(self):
        with mock.patch.object(cli, "read_state", return_value={"pid": 1234}):
            with mock.patch.object(cli, "_pid_is_alive", return_value=True):
                with mock.patch.object(cli, "_state_is_proxy", return_value=True):
                    with mock.patch.object(
                        cli, "_signal_process", side_effect=ProcessLookupError
                    ):
                        with mock.patch.object(cli, "clear_state"):
                            with redirect_stdout(io.StringIO()):
                                code = cli.main(["stop"])
        self.assertEqual(code, 0)


class TestCliCommands(unittest.TestCase):
    def test_no_command_prints_help(self):
        with redirect_stdout(io.StringIO()) as stdout:
            code = cli.main([])
        self.assertEqual(code, 1)
        self.assertIn("usage: us-proxy", stdout.getvalue())

    def test_group_without_subcommand_prints_help(self):
        with redirect_stdout(io.StringIO()) as stdout:
            code = cli.main(["pool"])
        self.assertEqual(code, 1)
        self.assertIn("usage: us-proxy", stdout.getvalue())

    def test_status_running_shows_yes(self):
        state = {"pid": 11, "host": "127.0.0.1", "port": 8080, "mode": "auto"}
        direct = geo.GeoInfo(ip="203.0.113.5", country="Australia", country_code="AU", city="Sydney", isp="Direct ISP")
        proxied = geo.GeoInfo(ip="198.51.100.7", country="United States", country_code="US", city="Ashburn", isp="US ISP")
        system = {"service": "Wi-Fi", "web": {"enabled": False, "server": "", "port": 0, "authenticated": False},
                  "secure_web": {"enabled": False, "server": "", "port": 0, "authenticated": False}}
        with mock.patch.object(cli, "read_state", return_value=state):
            with mock.patch.object(cli, "_pid_is_alive", return_value=True):
                with mock.patch.object(cli, "get_geo", side_effect=[direct, proxied]) as get_geo:
                    with mock.patch.object(cli, "get_system_proxy_status", return_value=system):
                        with redirect_stdout(io.StringIO()) as stdout:
                            code = cli.main(["status"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("RUNNING on 127.0.0.1:8080", output)
        self.assertIn("203.0.113.5", output)
        self.assertIn("198.51.100.7", output)
        self.assertIn("YES (US)", output)
        self.assertIn("System proxy: OFF", output)
        self.assertIn("proxy='http://127.0.0.1:8080'", str(get_geo.call_args_list[1]))

    def test_status_not_running(self):
        direct = geo.GeoInfo(ip="203.0.113.5", country_code="AU")
        with mock.patch.object(cli, "read_state", return_value={}):
            with mock.patch.object(cli, "get_geo", return_value=direct) as get_geo:
                with mock.patch.object(cli, "get_system_proxy_status", side_effect=system_proxy.SystemProxyError("nope")):
                    with redirect_stdout(io.StringIO()) as stdout:
                        code = cli.main(["status"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("STOPPED", output)
        self.assertIn("NOT RUNNING", output)
        self.assertIn("System proxy: unavailable", output)
        self.assertEqual(get_geo.call_count, 1)

    def test_status_handles_geo_failure(self):
        with mock.patch.object(cli, "read_state", return_value={}):
            with mock.patch.object(cli, "get_geo", side_effect=geo.GeoLookupError("offline")):
                with mock.patch.object(cli, "get_system_proxy_status", side_effect=system_proxy.SystemProxyError("nope")):
                    with redirect_stdout(io.StringIO()) as stdout:
                        code = cli.main(["status"])
        self.assertEqual(code, 0)
        self.assertIn("unavailable", stdout.getvalue())

    def test_test_command_reports_us_egress(self):
        info = geo.GeoInfo(ip="198.51.100.7", country="United States", country_code="US", city="Ashburn", isp="US ISP")
        with mock.patch.object(cli, "read_state", return_value={}):
            with mock.patch.object(cli, "get_geo", return_value=info) as get_geo:
                with redirect_stdout(io.StringIO()) as stdout:
                    code = cli.main(["test"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("198.51.100.7", output)
        self.assertIn("YES", output)
        self.assertEqual(get_geo.call_args.kwargs["proxy"], "http://127.0.0.1:8080")

    def test_test_command_uses_running_state_port(self):
        info = geo.GeoInfo(ip="198.51.100.7", country="United States", country_code="US")
        state = {"pid": 4242, "host": "0.0.0.0", "port": 9091, "mode": "auto"}
        with mock.patch.object(cli, "read_state", return_value=state):
            with mock.patch.object(cli, "_pid_is_alive", return_value=True):
                with mock.patch.object(cli, "get_geo", return_value=info) as get_geo:
                    with redirect_stdout(io.StringIO()):
                        code = cli.main(["test"])
        self.assertEqual(code, 0)
        self.assertEqual(get_geo.call_args.kwargs["proxy"], "http://127.0.0.1:9091")

    def test_test_command_ignores_dead_state(self):
        info = geo.GeoInfo(ip="198.51.100.7", country_code="US")
        state = {"pid": 4242, "host": "127.0.0.1", "port": 9091, "mode": "auto"}
        with mock.patch.object(cli, "read_state", return_value=state):
            with mock.patch.object(cli, "_pid_is_alive", return_value=False):
                with mock.patch.object(cli, "get_geo", return_value=info) as get_geo:
                    with redirect_stdout(io.StringIO()):
                        code = cli.main(["test"])
        self.assertEqual(code, 0)
        self.assertEqual(get_geo.call_args.kwargs["proxy"], "http://127.0.0.1:8080")

    def test_test_command_uses_custom_proxy_and_reports_non_us(self):
        info = geo.GeoInfo(ip="203.0.113.5", country="Germany", country_code="DE")
        with mock.patch.object(cli, "read_state", return_value={}):
            with mock.patch.object(cli, "get_geo", return_value=info) as get_geo:
                with redirect_stdout(io.StringIO()) as stdout:
                    code = cli.main(["test", "--proxy", "http://127.0.0.1:9090"])
        self.assertEqual(code, 0)
        self.assertEqual(get_geo.call_args.kwargs["proxy"], "http://127.0.0.1:9090")
        self.assertIn("NO", stdout.getvalue())

    def test_test_command_failure(self):
        with mock.patch.object(cli, "read_state", return_value={}):
            with mock.patch.object(cli, "get_geo", side_effect=geo.GeoLookupError("refused")):
                with redirect_stdout(io.StringIO()):
                    with redirect_stderr(io.StringIO()) as stderr:
                        code = cli.main(["test"])
        self.assertEqual(code, 1)
        self.assertIn("FAILED", stderr.getvalue())

    def test_pool_list_prints_proxies(self):
        fake_pool = mock.Mock()
        fake_pool.refresh_sync.return_value = 1
        fake_pool.list_proxies.return_value = [pool_module.Proxy("1.1.1.1", 8080, latency=0.25)]
        fake_pool.last_errors = []
        with mock.patch.object(cli, "ProxyPool", return_value=fake_pool):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["pool", "list"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("1.1.1.1:8080", output)
        self.assertIn("250 ms", output)

    def test_pool_refresh_empty_returns_error(self):
        fake_pool = mock.Mock()
        fake_pool.refresh_sync.return_value = 0
        fake_pool.list_proxies.return_value = []
        fake_pool.last_errors = ["source failed"]
        with mock.patch.object(cli, "ProxyPool", return_value=fake_pool):
            with redirect_stdout(io.StringIO()):
                with redirect_stderr(io.StringIO()) as stderr:
                    code = cli.main(["pool", "refresh"])
        self.assertEqual(code, 1)
        self.assertIn("source failed", stderr.getvalue())

    def test_vpngate_list(self):
        server = vpngate.VpnGateServer(
            hostname="vpn123", ip="1.2.3.4", score=100, ping=12, speed=8_000_000, country_short="US"
        )
        with mock.patch.object(cli, "get_us_servers", return_value=[server]) as get_servers:
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpngate", "list", "--limit", "5"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("1.2.3.4", output)
        self.assertIn("vpn123", output)
        self.assertIn("1.0 Mbps", output)
        get_servers.assert_called_once_with(limit=5)

    def test_vpngate_list_failure(self):
        with mock.patch.object(cli, "get_us_servers", side_effect=vpngate.VpnGateError("down")):
            with redirect_stderr(io.StringIO()) as stderr:
                code = cli.main(["vpngate", "list"])
        self.assertEqual(code, 1)
        self.assertIn("down", stderr.getvalue())

    def test_vpngate_export_writes_profile(self):
        server = vpngate.VpnGateServer(hostname="vpn123", ip="1.2.3.4", config_base64=BLOB)
        with mock.patch.object(cli, "get_us_servers", return_value=[server]) as get_servers:
            with mock.patch.object(cli, "export_ovpn", return_value=Path("/tmp/us-vpn.ovpn")) as export:
                with mock.patch.object(cli, "openvpn_available", return_value=False):
                    with redirect_stdout(io.StringIO()) as stdout:
                        code = cli.main(
                            ["vpngate", "export", "--index", "0", "--output", "us-vpn.ovpn"]
                        )
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Saved", output)
        self.assertIn("brew install openvpn", output)
        export.assert_called_once_with(server, "us-vpn.ovpn")
        get_servers.assert_called_once_with(limit=1)

    def test_vpngate_export_out_of_range(self):
        with mock.patch.object(cli, "get_us_servers", return_value=[]):
            with redirect_stderr(io.StringIO()) as stderr:
                code = cli.main(["vpngate", "export", "--index", "3"])
        self.assertEqual(code, 1)
        self.assertIn("index 3", stderr.getvalue())

    def test_vpn_group_without_subcommand_prints_help(self):
        with redirect_stdout(io.StringIO()) as stdout:
            code = cli.main(["vpn"])
        self.assertEqual(code, 1)
        self.assertIn("usage: us-proxy", stdout.getvalue())

    def test_vpn_list_prints_candidates(self):
        server = vpngate.VpnGateServer(
            hostname="vpn123", ip="1.2.3.4", score=100, ping=12, speed=8_000_000
        )
        backend = mock.Mock()
        backend.list_servers.return_value = [server]
        with mock.patch.object(cli, "VpnBackend", return_value=backend) as backend_cls:
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "list", "--limit", "5"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("1.2.3.4", output)
        self.assertIn("vpn123", output)
        self.assertIn("1.0 Mbps", output)
        backend_cls.assert_called_once_with()
        backend.list_servers.assert_called_once_with(5)

    def test_vpn_list_failure(self):
        backend = mock.Mock()
        backend.list_servers.side_effect = vpngate.VpnGateError("down")
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stderr(io.StringIO()) as stderr:
                code = cli.main(["vpn", "list"])
        self.assertEqual(code, 1)
        self.assertIn("down", stderr.getvalue())

    def test_vpn_list_without_servers(self):
        backend = mock.Mock()
        backend.list_servers.return_value = []
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "list"])
        self.assertEqual(code, 1)
        self.assertIn("No US VPNGate servers", stdout.getvalue())

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_start_stops_the_proxy_then_verifies_the_tunnel(self):
        events = []
        result = {
            "started": True,
            "running": True,
            "pid": 4242,
            "index": 0,
            "count": 2,
            "servers": [{"ip": "47.185.19.135", "port": 1194, "proto": "udp"}],
            "server": "47.185.19.135",
            "profile": "/tmp/p.ovpn",
            "log_file": "/tmp/openvpn.log",
            "egress": vpn_backend.EGRESS_US,
            "ip": "47.185.19.135",
            "city": "Fort Worth",
            "country": "United States",
        }
        backend = mock.Mock()

        def start(**kwargs):
            events.append("tunnel")
            return result

        backend.start.side_effect = start
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with mock.patch.object(
                cli, "read_state", return_value={"pid": 4242, "host": "127.0.0.1", "port": 8080}
            ):
                with mock.patch.object(cli, "_pid_is_alive", return_value=True), \
                        mock.patch.object(cli, "_state_is_proxy", return_value=True):
                    with mock.patch.object(cli, "_wait_for_exit", return_value=True):
                        with mock.patch.object(
                            cli, "_signal_process", side_effect=lambda *a: events.append("proxy")
                        ):
                            with mock.patch.object(cli, "clear_state"):
                                with mock.patch.object(
                                    cli,
                                    "disable_system_proxy",
                                    side_effect=lambda **kw: events.append("system")
                                    or {"service": "Wi-Fi"},
                                ) as disable:
                                    with redirect_stdout(io.StringIO()) as stdout:
                                        code = cli.main(["vpn", "start", "--servers", "2"])

        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertEqual(events, ["proxy", "system", "tunnel"])
        disable.assert_called_once_with()
        backend.start.assert_called_once_with(index=0, count=2)
        self.assertIn("RUNNING", output)
        self.assertIn("US - 47.185.19.135 (Fort Worth, United States)", output)

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_start_reports_a_non_us_egress(self):
        backend = mock.Mock()
        backend.start.return_value = {
            "started": True,
            "running": True,
            "pid": 4242,
            "servers": [],
            "index": 0,
            "profile": "/tmp/p.ovpn",
            "log_file": "/tmp/openvpn.log",
            "egress": vpn_backend.EGRESS_NOT_US,
            "ip": "203.0.113.5",
            "country": "Germany",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with mock.patch.object(cli, "read_state", return_value={}):
                with mock.patch.object(cli, "disable_system_proxy", return_value={"service": "Wi-Fi"}):
                    with redirect_stdout(io.StringIO()):
                        with redirect_stderr(io.StringIO()) as stderr:
                            code = cli.main(["vpn", "start"])
        self.assertEqual(code, 1)
        self.assertIn("NOT US", stderr.getvalue())

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_start_reports_an_unverified_egress(self):
        backend = mock.Mock()
        backend.start.return_value = {
            "started": True,
            "running": True,
            "pid": 4242,
            "servers": [],
            "egress": vpn_backend.EGRESS_UNKNOWN,
            "error": "egress lookup failed: offline",
            "log_file": "/tmp/openvpn.log",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with mock.patch.object(cli, "read_state", return_value={}):
                with mock.patch.object(cli, "disable_system_proxy", return_value={"service": "Wi-Fi"}):
                    with redirect_stdout(io.StringIO()):
                        with redirect_stderr(io.StringIO()) as stderr:
                            code = cli.main(["vpn", "start"])
        self.assertEqual(code, 1)
        self.assertIn("offline", stderr.getvalue())

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_start_reports_a_failed_start(self):
        backend = mock.Mock()
        backend.start.return_value = {
            "started": False,
            "running": False,
            "error": "OpenVPN did not report a pid within 45s",
            "log_file": "/tmp/openvpn.log",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with mock.patch.object(cli, "read_state", return_value={}):
                with mock.patch.object(cli, "disable_system_proxy", return_value={"service": "Wi-Fi"}):
                    with redirect_stdout(io.StringIO()):
                        with redirect_stderr(io.StringIO()) as stderr:
                            code = cli.main(["vpn", "start"])
        self.assertEqual(code, 1)
        self.assertIn("did not report a pid", stderr.getvalue())

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_start_surfaces_backend_errors(self):
        backend = mock.Mock()
        backend.start.side_effect = vpn_backend.VpnBackendError("no US server at index 3")
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with mock.patch.object(cli, "read_state", return_value={}):
                with mock.patch.object(
                    cli, "disable_system_proxy", side_effect=system_proxy.SystemProxyError("denied")
                ):
                    with redirect_stdout(io.StringIO()) as stdout:
                        with redirect_stderr(io.StringIO()) as stderr:
                            code = cli.main(["vpn", "start", "--index", "3"])
        self.assertEqual(code, 1)
        self.assertIn("index 3", stderr.getvalue())
        self.assertIn("denied", stdout.getvalue())

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_stop(self):
        backend = mock.Mock()
        backend.stop.return_value = True
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "stop"])
        self.assertEqual(code, 0)
        self.assertIn("stopped", stdout.getvalue())

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_stop_when_not_running(self):
        backend = mock.Mock()
        backend.stop.return_value = False
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "stop"])
        self.assertEqual(code, 0)
        self.assertIn("was not running", stdout.getvalue())

    def test_vpn_status_running(self):
        backend = mock.Mock()
        backend.status.return_value = {
            "running": True,
            "pid": 4242,
            "server": "47.185.19.135",
            "ip": "47.185.19.135",
            "country": "United States",
            "city": "Fort Worth",
            "egress": vpn_backend.EGRESS_US,
            "profile": "/tmp/p.ovpn",
            "log_file": "/tmp/openvpn.log",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "status"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("RUNNING (pid 4242)", output)
        self.assertIn("47.185.19.135", output)
        self.assertIn("Fort Worth", output)
        backend.status.assert_called_once_with()

    def test_vpn_status_reports_the_kill_switch_and_the_in_tunnel_resolver(self):
        backend = mock.Mock()
        backend.status.return_value = {
            "running": True,
            "pid": 4242,
            "server": "47.185.19.135",
            "ip": "47.185.19.135",
            "country": "United States",
            "egress": vpn_backend.EGRESS_US,
            "profile": "/tmp/p.ovpn",
            "log_file": "/tmp/openvpn.log",
            "firewall": True,
            "dns": "1.1.1.1",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "status"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Kill switch : ON\n", output)
        self.assertIn("DNS         : 1.1.1.1 (in tunnel)\n", output)

        backend.status.return_value["firewall"] = False
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "status"])
        self.assertEqual(code, 0)
        self.assertIn("Kill switch : OFF\n", stdout.getvalue())

    def test_vpn_status_prints_nothing_extra_without_protection_state(self):
        backend = mock.Mock()
        backend.status.return_value = {
            "running": True,
            "pid": 4242,
            "server": "47.185.19.135",
            "egress": vpn_backend.EGRESS_US,
            "ip": "47.185.19.135",
            "country": "United States",
            "profile": "/tmp/p.ovpn",
            "log_file": "/tmp/openvpn.log",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "status"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertNotIn("Kill switch", output)
        self.assertNotIn("in tunnel", output)

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_start_reports_the_kill_switch_and_the_in_tunnel_resolver(self):
        backend = mock.Mock()
        backend.start.return_value = {
            "started": True,
            "running": True,
            "pid": 4242,
            "servers": [{"ip": "47.185.19.135", "port": 1194, "proto": "udp"}],
            "index": 0,
            "profile": "/tmp/p.ovpn",
            "log_file": "/tmp/openvpn.log",
            "egress": vpn_backend.EGRESS_US,
            "ip": "47.185.19.135",
            "city": "Fort Worth",
            "country": "United States",
            "firewall": True,
            "dns": "9.9.9.9",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with mock.patch.object(cli, "read_state", return_value={}):
                with mock.patch.object(cli, "clear_state"):
                    with mock.patch.object(
                        cli, "disable_system_proxy", return_value={"service": "Wi-Fi"}
                    ):
                        with redirect_stdout(io.StringIO()) as stdout:
                            code = cli.main(["vpn", "start", "--servers", "2"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Kill switch : ON\n", output)
        self.assertIn("DNS         : 9.9.9.9 (in tunnel)\n", output)

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_start_no_killswitch_is_passed_to_the_backend(self):
        backend = mock.Mock()
        backend.start.return_value = {
            "started": True,
            "running": True,
            "pid": 4242,
            "servers": [],
            "index": 0,
            "profile": "/tmp/p.ovpn",
            "log_file": "/tmp/openvpn.log",
            "egress": vpn_backend.EGRESS_US,
            "ip": "47.185.19.135",
            "city": "Fort Worth",
            "country": "United States",
            "firewall": False,
            "dns": "1.1.1.1",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend) as backend_cls:
            with mock.patch.object(cli, "read_state", return_value={}):
                with mock.patch.object(cli, "clear_state"):
                    with mock.patch.object(
                        cli, "disable_system_proxy", return_value={"service": "Wi-Fi"}
                    ):
                        with redirect_stdout(io.StringIO()) as stdout:
                            code = cli.main(["vpn", "start", "--no-killswitch"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        # The flag belongs to the construction, not to ``start()``, whose
        # keyword arguments the CLI pins.
        backend_cls.assert_called_once_with(killswitch=False)
        self.assertIn("Kill switch : OFF\n", output)
        self.assertIn("DNS         : 1.1.1.1 (in tunnel)\n", output)

    def test_vpn_status_names_the_connected_relay(self):
        backend = mock.Mock()
        backend.status.return_value = {
            "running": True,
            "pid": 4242,
            "server": "130.215.223.9",
            "remote": "47.185.19.135:1194",
            "egress": vpn_backend.EGRESS_UNKNOWN,
            "error": "egress lookup failed: offline",
            "profile": "/tmp/p.ovpn",
            "log_file": "/tmp/openvpn.log",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "status"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Server      : 47.185.19.135:1194", output)
        self.assertNotIn("130.215.223.9", output)
        self.assertNotIn("(configured)", output)

    def test_vpn_status_marks_the_profile_remote_as_configured(self):
        backend = mock.Mock()
        backend.status.return_value = {
            "running": True,
            "pid": 4242,
            "server": "130.215.223.9",
            "remote": "",
            "egress": vpn_backend.EGRESS_US,
            "ip": "47.185.19.135",
            "city": "Fort Worth",
            "country": "United States",
            "profile": "/tmp/p.ovpn",
            "log_file": "/tmp/openvpn.log",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "status"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Server      : 130.215.223.9 (configured)", output)

    def test_vpn_status_stopped_and_unverified(self):
        backend = mock.Mock()
        backend.status.return_value = {"running": False, "pid": None, "egress": vpn_backend.EGRESS_DOWN}
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "status"])
        self.assertEqual(code, 0)
        self.assertIn("STOPPED", stdout.getvalue())

        backend.status.return_value = {
            "running": True,
            "pid": 4242,
            "server": "1.1.1.1",
            "egress": vpn_backend.EGRESS_UNKNOWN,
            "error": "egress lookup failed: offline",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "status"])
        self.assertEqual(code, 0)
        self.assertIn("UNKNOWN", stdout.getvalue())

    def test_vpn_status_surfaces_backend_errors(self):
        backend = mock.Mock()
        backend.status.side_effect = vpn_backend.VpnBackendError("boom")
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stderr(io.StringIO()) as stderr:
                code = cli.main(["vpn", "status"])
        self.assertEqual(code, 1)
        self.assertIn("boom", stderr.getvalue())

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_rotate_continues_from_the_stored_index(self):
        backend = mock.Mock()
        backend.read_state.return_value = {"index": 0, "count": 4}
        backend.rotate.return_value = {
            "running": True,
            "pid": 4242,
            "servers": [],
            "index": 4,
            "profile": "/tmp/p.ovpn",
            "log_file": "/tmp/openvpn.log",
            "egress": vpn_backend.EGRESS_US,
            "ip": "47.185.19.135",
            "city": "Fort Worth",
            "country": "United States",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "rotate"])
        self.assertEqual(code, 0)
        backend.rotate.assert_called_once_with(index_next=4, count=8)
        self.assertIn("US - 47.185.19.135", stdout.getvalue())

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_rotate_accepts_an_explicit_index(self):
        backend = mock.Mock()
        backend.rotate.return_value = {
            "running": True,
            "pid": 1,
            "servers": [],
            "index": 6,
            "egress": vpn_backend.EGRESS_US,
            "ip": "47.185.19.135",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()):
                code = cli.main(["vpn", "rotate", "--index", "6", "--servers", "3"])
        self.assertEqual(code, 0)
        backend.read_state.assert_not_called()
        backend.rotate.assert_called_once_with(index_next=6, count=3)

    def test_mac_on(self):
        status = {"service": "Wi-Fi", "web": {}, "secure_web": {}}
        with mock.patch.object(cli, "read_state", return_value={}):
            with mock.patch.object(cli, "enable_system_proxy", return_value=status) as enable:
                with redirect_stdout(io.StringIO()) as stdout:
                    code = cli.main(["mac", "on", "--port", "9090", "--service", "Wi-Fi"])
        self.assertEqual(code, 0)
        enable.assert_called_once_with(host="127.0.0.1", port=9090, service="Wi-Fi")
        self.assertIn("Wi-Fi", stdout.getvalue())

    def test_mac_on_uses_running_state_port(self):
        status = {"service": "Wi-Fi", "web": {}, "secure_web": {}}
        state = {"pid": 4242, "host": "0.0.0.0", "port": 9099, "mode": "auto"}
        with mock.patch.object(cli, "read_state", return_value=state):
            with mock.patch.object(cli, "_pid_is_alive", return_value=True):
                with mock.patch.object(cli, "enable_system_proxy", return_value=status) as enable:
                    with redirect_stdout(io.StringIO()) as stdout:
                        code = cli.main(["mac", "on"])
        self.assertEqual(code, 0)
        enable.assert_called_once_with(host="127.0.0.1", port=9099, service=None)
        self.assertIn("127.0.0.1:9099", stdout.getvalue())

    def test_mac_on_defaults_when_state_empty(self):
        status = {"service": "Wi-Fi", "web": {}, "secure_web": {}}
        with mock.patch.object(cli, "read_state", return_value={}):
            with mock.patch.object(cli, "enable_system_proxy", return_value=status) as enable:
                with redirect_stdout(io.StringIO()):
                    code = cli.main(["mac", "on"])
        self.assertEqual(code, 0)
        enable.assert_called_once_with(host="127.0.0.1", port=8080, service=None)

    def test_mac_on_failure(self):
        with mock.patch.object(cli, "read_state", return_value={}):
            with mock.patch.object(cli, "enable_system_proxy", side_effect=system_proxy.SystemProxyError("denied")):
                with redirect_stderr(io.StringIO()) as stderr:
                    code = cli.main(["mac", "on"])
        self.assertEqual(code, 1)
        self.assertIn("denied", stderr.getvalue())

    def test_mac_off(self):
        with mock.patch.object(
            cli, "disable_system_proxy", return_value={"service": "Wi-Fi"}
        ) as disable:
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["mac", "off", "--service", "Wi-Fi"])
        self.assertEqual(code, 0)
        disable.assert_called_once_with(service="Wi-Fi")
        self.assertIn("disabled", stdout.getvalue())

    def test_mac_status(self):
        status = {
            "service": "Wi-Fi",
            "web": {"enabled": True, "server": "127.0.0.1", "port": 8080, "authenticated": False},
            "secure_web": {"enabled": True, "server": "127.0.0.1", "port": 8080, "authenticated": False},
        }
        with mock.patch.object(cli, "get_system_proxy_status", return_value=status):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["mac", "status"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Wi-Fi", output)
        self.assertIn("ON", output)

    def test_tor_start(self):
        fake = mock.Mock()
        fake.socks_port = 9050
        fake.proxy_url = "socks5h://127.0.0.1:9050"
        fake.start.return_value = tor_backend.TorStatus(
            running=True, pid=99, socks_port=9050, data_dir="/tmp",
            pid_file="/tmp/tor.pid", log_file="/tmp/tor.log",
        )
        with mock.patch.object(cli, "TorBackend", return_value=fake):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["tor", "start", "--timeout", "15"])
        self.assertEqual(code, 0)
        fake.start.assert_called_once_with(timeout=15)
        self.assertIn("99", stdout.getvalue())

    def test_tor_start_missing_binary(self):
        fake = mock.Mock()
        fake.socks_port = 9050
        fake.start.side_effect = tor_backend.TorNotFoundError("no tor")
        with mock.patch.object(cli, "TorBackend", return_value=fake):
            with redirect_stdout(io.StringIO()):
                with redirect_stderr(io.StringIO()) as stderr:
                    code = cli.main(["tor", "start"])
        self.assertEqual(code, 1)
        self.assertIn("no tor", stderr.getvalue())

    def test_tor_stop(self):
        fake = mock.Mock()
        fake.stop.return_value = True
        with mock.patch.object(cli, "TorBackend", return_value=fake):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["tor", "stop"])
        self.assertEqual(code, 0)
        self.assertIn("Tor stopped", stdout.getvalue())

    def test_tor_stop_was_not_running(self):
        fake = mock.Mock()
        fake.stop.return_value = False
        with mock.patch.object(cli, "TorBackend", return_value=fake):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["tor", "stop"])
        self.assertEqual(code, 0)
        self.assertIn("not running", stdout.getvalue())

    def test_tor_status(self):
        fake = mock.Mock()
        fake.proxy_url = "socks5h://127.0.0.1:9050"
        fake.status.return_value = tor_backend.TorStatus(
            running=True, pid=99, socks_port=9050, data_dir="/tmp",
            pid_file="/tmp/tor.pid", log_file="/tmp/tor.log",
        )
        with mock.patch.object(cli, "TorBackend", return_value=fake):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["tor", "status"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("RUNNING", output)
        self.assertIn("99", output)

    def test_root_script_helper_pid_checks(self):
        with mock.patch.object(cli.os, "kill") as kill:
            self.assertTrue(cli._pid_is_alive(123))
        kill.assert_called_once_with(123, 0)
        with mock.patch.object(cli.os, "kill", side_effect=ProcessLookupError):
            self.assertFalse(cli._pid_is_alive(123))
        with mock.patch.object(cli.os, "kill", side_effect=PermissionError):
            self.assertTrue(cli._pid_is_alive(123))
        with mock.patch.object(cli.os, "kill", side_effect=OSError):
            self.assertFalse(cli._pid_is_alive(123))

    def test_state_helpers(self):
        self.assertFalse(cli._state_running({}))
        self.assertFalse(cli._state_running({"pid": "nope"}))
        with mock.patch.object(cli, "_pid_is_alive", return_value=True):
            self.assertTrue(cli._state_running({"pid": 5}))
        self.assertEqual(cli._state_pid({"pid": "7"}), 7)
        self.assertIsNone(cli._state_pid({}))


# ---------------------------------------------------------------------------
# multi-country selection
# ---------------------------------------------------------------------------


SG_GEO = geo.GeoInfo(
    ip="103.6.151.10",
    country="Singapore",
    country_code="SG",
    city="Singapore",
    isp="VPNGate",
)


class TestMultiCountryGeo(unittest.TestCase):
    def test_normalize_country_codes_names_and_aliases(self):
        self.assertEqual(geo.normalize_country("SG"), "SG")
        self.assertEqual(geo.normalize_country("sg"), "SG")
        self.assertEqual(geo.normalize_country("singapore"), "SG")
        self.assertEqual(geo.normalize_country("Singapore"), "SG")
        self.assertEqual(geo.normalize_country("United States"), "US")
        self.assertEqual(geo.normalize_country("us"), "US")
        self.assertEqual(geo.normalize_country("uk"), "GB")
        self.assertEqual(geo.normalize_country("United Kingdom"), "GB")

    def test_normalize_country_defaults_and_rejects(self):
        for value in (None, "", "   "):
            self.assertEqual(geo.normalize_country(value), "US")
        with self.assertRaises(ValueError):
            geo.normalize_country("notacountry")

    def test_country_name(self):
        self.assertEqual(geo.country_name("SG"), "Singapore")
        self.assertEqual(geo.country_name("singapore"), "Singapore")
        self.assertEqual(geo.country_name("US"), "United States")
        # A valid code that is not selectable falls back to the code itself.
        self.assertEqual(geo.country_name("ZZ"), "ZZ")

    def test_list_supported_countries(self):
        rows = geo.list_supported_countries()
        codes = [row["code"] for row in rows]
        self.assertIn("US", codes)
        self.assertIn("SG", codes)
        self.assertEqual(
            next(row["name"] for row in rows if row["code"] == "SG"), "Singapore"
        )
        self.assertEqual(
            next(row["name"] for row in rows if row["code"] == "US"), "United States"
        )

    def test_geo_info_is_country(self):
        info = geo.GeoInfo(ip="1.2.3.4", country="Singapore", country_code="SG")
        self.assertTrue(info.is_country("SG"))
        self.assertTrue(info.is_country("singapore"))
        self.assertFalse(info.is_country("US"))
        self.assertFalse(info.is_us)

    def test_is_country_ip(self):
        info = geo.GeoInfo(ip="1.2.3.4", country="Singapore", country_code="SG")
        with mock.patch.object(geo, "get_geo", return_value=info):
            self.assertTrue(geo.is_country_ip("SG"))
            self.assertFalse(geo.is_country_ip("US"))
        with self.assertRaises(ValueError):
            geo.is_country_ip("notacountry")


class TestMultiCountryVpnGate(unittest.TestCase):
    def test_parse_csv_filters_by_code_and_alias(self):
        text = csv_text(
            csv_row(hostname="sg1", ip="2.2.2.2", country="Singapore", code="SG"),
            csv_row(),
        )
        by_code = vpngate.parse_csv(text, country="SG")
        by_alias = vpngate.parse_csv(text, country="singapore")
        self.assertEqual([server.hostname for server in by_code], ["sg1"])
        self.assertEqual([server.hostname for server in by_alias], ["sg1"])
        self.assertEqual(
            [server.hostname for server in vpngate.parse_csv(text, country="US")],
            ["vpn1"],
        )

    def test_get_servers_resolves_country_and_limit(self):
        text = csv_text(
            csv_row(hostname="us1", ip="1.1.1.1"),
            csv_row(hostname="sg1", ip="2.2.2.2", country="Singapore", code="SG"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            servers = vpngate.get_servers(
                country="singapore",
                limit=1,
                fetcher=lambda url, timeout: text,
                cache_path=Path(tmp) / "c.csv",
            )
        self.assertEqual(len(servers), 1)
        self.assertEqual(servers[0].hostname, "sg1")

    def test_list_available_countries_counts_relays(self):
        text = csv_text(
            csv_row(hostname="us1", ip="1.1.1.1"),
            csv_row(hostname="us2", ip="1.1.1.2", score="90"),
            csv_row(hostname="sg1", ip="2.2.2.2", country="Singapore", code="SG"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            rows = vpngate.list_available_countries(
                fetcher=lambda url, timeout: text, cache_path=Path(tmp) / "c.csv"
            )
        self.assertEqual([row["code"] for row in rows], ["US", "SG"])
        self.assertEqual(rows[0]["servers"], 2)
        self.assertEqual(rows[1]["name"], "Singapore")
        self.assertEqual(rows[1]["servers"], 1)


class TestMultiCountryVpnBackend(unittest.TestCase):
    def test_list_servers_targets_the_backend_country(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, country="SG")
            with mock.patch.object(
                vpn_backend.vpngate, "get_servers", return_value=["sentinel"]
            ) as get_servers:
                servers = backend.list_servers(limit=1)
        self.assertEqual(backend.country, "SG")
        self.assertEqual(servers, ["sentinel"])
        get_servers.assert_called_once_with(
            country="SG", limit=1, timeout=15.0, fetcher=None
        )

    def test_verify_egress_matches_sg_and_rejects_us(self):
        with tempfile.TemporaryDirectory() as tmp:
            matching = vpn_backend.VpnBackend(
                state_dir=tmp, country="SG", geo_lookup=lambda **kwargs: SG_GEO
            )
            result = matching._verify_egress(timeout=0.0)
            self.assertEqual(result["egress"], vpn_backend.EGRESS_US)
            self.assertEqual(result["target_country"], "SG")
            self.assertEqual(result["country_code"], "SG")

            other = vpn_backend.VpnBackend(
                state_dir=tmp, country="SG", geo_lookup=lambda **kwargs: US_GEO
            )
            rejected = other._verify_egress(timeout=0.0)
        self.assertEqual(rejected["egress"], vpn_backend.EGRESS_NOT_US)
        self.assertEqual(rejected["country_code"], "US")

    def test_start_persists_the_target_country(self):
        holder = {}
        runner = FakePrivilegedRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=runner,
                geo_lookup=lambda **kwargs: SG_GEO,
                openvpn=FAKE_OPENVPN,
                country="SG",
            )
            holder["backend"] = backend
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                result = backend.start(
                    servers=[vpn_server()], timeout=0.05, poll_interval=0.0
                )
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        self.assertTrue(result["running"])
        self.assertEqual(result["target_country"], "SG")
        self.assertEqual(result["egress"], vpn_backend.EGRESS_US)
        self.assertEqual(state["target_country"], "SG")

    def test_rotate_reads_the_stored_target_country(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, country="US")
            backend.state_file.write_text(
                json.dumps({"target_country": "SG", "index": 0, "count": 4}),
                encoding="utf-8",
            )
            with mock.patch.object(backend, "stop", return_value=False):
                with mock.patch.object(
                    backend, "start", return_value={"started": True, "running": True}
                ) as start:
                    backend.rotate(index_next=4, count=2)

        self.assertEqual(backend.country, "SG")
        start.assert_called_once_with(
            index=4,
            count=2,
            timeout=vpn_backend.START_TIMEOUT,
            poll_interval=vpn_backend.POLL_INTERVAL,
        )


def monosans_item(host, port, iso_code, protocol="http"):
    return {
        "protocol": protocol,
        "host": host,
        "port": port,
        "geolocation": {"country": {"iso_code": iso_code}},
    }


class TestMultiCountryPool(unittest.TestCase):
    def test_proxyscrape_and_geonode_urls(self):
        self.assertIn("country=SG", pool_module.proxyscrape_url("SG"))
        self.assertIn("country=SG", pool_module.proxyscrape_url("singapore"))
        self.assertIn("country=SG", pool_module.geonode_url("SG"))
        self.assertIn("country=US", pool_module.proxyscrape_url(None))
        self.assertIn("country=US", pool_module.geonode_url(None))

    def test_fetch_monosans_filters_sg(self):
        payload = json.dumps(
            [
                monosans_item("1.1.1.1", 8080, "US"),
                monosans_item("4.4.4.4", 8000, "SG"),
                monosans_item("5.5.5.5", 8001, "JP"),
                monosans_item("6.6.6.6", 8002, "SG", protocol="socks5"),
            ]
        )
        proxies = pool_module.fetch_monosans(
            fetcher=lambda url, timeout: payload, country="SG"
        )
        self.assertEqual([proxy.address for proxy in proxies], ["4.4.4.4:8000"])

    def test_pool_binds_country_into_default_sources(self):
        pool = pool_module.ProxyPool(country="SG")
        self.assertEqual(pool.country, "SG")
        self.assertEqual(len(pool._sources), 3)
        self.assertEqual(
            [source.keywords for source in pool._sources], [{"country": "SG"}] * 3
        )

    def test_pool_refresh_with_two_arg_sources(self):
        def source(timeout, fetcher):
            return [pool_module.Proxy("1.1.1.1", 80)]

        async def fake_check(proxy, timeout=2.5, target=None):
            proxy.latency = 0.1
            return True

        pool = pool_module.ProxyPool(country="SG", sources=(source,), max_proxies=5)
        with mock.patch.object(pool_module, "check_proxy", fake_check):
            count = asyncio.run(pool.refresh())
        self.assertEqual(count, 1)
        self.assertEqual(pool.get_proxy().host, "1.1.1.1")


class TestMultiCountryTor(unittest.TestCase):
    def test_build_command_restricts_to_the_country(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(
                data_dir=tmp, tor_binary="/usr/bin/tor", country="SG"
            )
            command = backend.build_command()
        self.assertEqual(backend.country, "SG")
        self.assertEqual(command[command.index("--ExitNodes") + 1], "{sg}")
        self.assertEqual(command[command.index("--StrictNodes") + 1], "1")

    def test_verify_country_exit_accepts_sg(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(
                data_dir=tmp,
                which=lambda name: None,
                country="SG",
                geo_check=lambda url: SG_GEO,
            )
            info = backend.verify_country_exit(timeout=1)
        self.assertEqual(info.country_code, "SG")

    def test_verify_country_exit_rejects_us(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(
                data_dir=tmp,
                which=lambda name: None,
                country="SG",
                geo_check=lambda url: US_GEO,
            )
            with self.assertRaises(tor_backend.TorExitError):
                backend.verify_country_exit(timeout=0)


class TestMultiCountryCli(unittest.TestCase):
    def setUp(self):
        self.parser = cli.build_parser()

    def test_parser_accepts_country_flags(self):
        self.assertEqual(
            self.parser.parse_args(["vpn", "list", "-c", "SG"]).country, "SG"
        )
        self.assertEqual(
            self.parser.parse_args(["start", "--country", "singapore"]).country,
            "singapore",
        )
        self.assertTrue(self.parser.parse_args(["countries", "--live"]).live)
        self.assertFalse(self.parser.parse_args(["countries"]).live)
        for argv in (["pool", "list"], ["test"], ["vpn", "status"], ["tor", "start"]):
            self.assertIsNone(self.parser.parse_args(argv).country)

    def test_countries_lists_supported(self):
        with redirect_stdout(io.StringIO()) as stdout:
            code = cli.main(["countries"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("SG", output)
        self.assertIn("Singapore", output)
        self.assertIn("US", output)
        self.assertIn("United States", output)

    def test_countries_live_queries_vpngate(self):
        rows = [{"code": "SG", "name": "Singapore", "servers": 3}]
        with mock.patch.object(
            cli, "list_available_countries", return_value=rows
        ) as live:
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["countries", "--live"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        live.assert_called_once_with()
        self.assertIn("Live VPNGate countries", output)
        self.assertIn("Singapore", output)

    def test_vpn_and_vpngate_countries(self):
        rows = [{"code": "SG", "name": "Singapore", "servers": 3}]
        for argv in (["vpn", "countries"], ["vpngate", "countries"]):
            with mock.patch.object(
                cli, "list_available_countries", return_value=rows
            ) as live:
                with redirect_stdout(io.StringIO()) as stdout:
                    code = cli.main(argv)
            self.assertEqual(code, 0, argv)
            live.assert_called_once_with()
            self.assertIn("SG", stdout.getvalue())

    def test_vpn_list_with_country(self):
        server = vpngate.VpnGateServer(
            hostname="sg1",
            ip="1.2.3.4",
            score=100,
            ping=12,
            speed=8_000_000,
            country_short="SG",
        )
        backend = mock.Mock()
        backend.list_servers.return_value = [server]
        with mock.patch.object(cli, "VpnBackend", return_value=backend) as backend_cls:
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpn", "list", "--country", "SG", "--limit", "5"])
        self.assertEqual(code, 0)
        backend_cls.assert_called_once_with(country="SG")
        backend.list_servers.assert_called_once_with(5)
        self.assertIn("1.2.3.4", stdout.getvalue())

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_start_with_country(self):
        backend = mock.Mock()
        backend.start.return_value = {
            "started": True,
            "running": True,
            "pid": 4242,
            "servers": [],
            "index": 0,
            "profile": "/tmp/p.ovpn",
            "log_file": "/tmp/openvpn.log",
            "egress": vpn_backend.EGRESS_US,
            "ip": "1.2.3.4",
            "city": "Singapore",
            "country": "Singapore",
            "target_country": "SG",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend) as backend_cls:
            with mock.patch.object(cli, "read_state", return_value={}):
                with mock.patch.object(cli, "clear_state"):
                    with mock.patch.object(
                        cli, "disable_system_proxy", return_value={"service": "Wi-Fi"}
                    ):
                        with redirect_stdout(io.StringIO()) as stdout:
                            code = cli.main(
                                ["vpn", "start", "--country", "SG", "--servers", "2"]
                            )
        self.assertEqual(code, 0)
        backend_cls.assert_called_once_with(country="SG", killswitch=True)
        backend.start.assert_called_once_with(index=0, count=2)
        self.assertIn("SG - 1.2.3.4", stdout.getvalue())

    def test_vpngate_list_with_country(self):
        server = vpngate.VpnGateServer(
            hostname="sg1",
            ip="1.2.3.4",
            score=100,
            ping=12,
            speed=8_000_000,
            country_short="SG",
        )
        with mock.patch.object(cli, "get_servers", return_value=[server]) as get_servers:
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["vpngate", "list", "--country", "SG", "--limit", "5"])
        self.assertEqual(code, 0)
        get_servers.assert_called_once_with(country="SG", limit=5)
        self.assertIn("1.2.3.4", stdout.getvalue())

    def test_pool_list_with_country(self):
        fake_pool = mock.Mock()
        fake_pool.refresh_sync.return_value = 1
        fake_pool.list_proxies.return_value = [
            pool_module.Proxy("1.1.1.1", 8080, latency=0.25)
        ]
        fake_pool.last_errors = []
        with mock.patch.object(cli, "ProxyPool", return_value=fake_pool) as pool_cls:
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["pool", "list", "--country", "SG"])
        self.assertEqual(code, 0)
        pool_cls.assert_called_once_with(max_proxies=10, country="SG")
        self.assertIn("1.1.1.1:8080", stdout.getvalue())

    def test_tor_start_with_country(self):
        fake = mock.Mock()
        fake.socks_port = 9050
        fake.proxy_url = "socks5h://127.0.0.1:9050"
        fake.start.return_value = tor_backend.TorStatus(
            running=True,
            pid=99,
            socks_port=9050,
            data_dir="/tmp",
            pid_file="/tmp/tor.pid",
            log_file="/tmp/tor.log",
        )
        with mock.patch.object(cli, "TorBackend", return_value=fake) as backend_cls:
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["tor", "start", "--country", "SG"])
        self.assertEqual(code, 0)
        backend_cls.assert_called_once_with(country="SG")
        fake.start.assert_called_once_with(timeout=60.0)
        self.assertIn("SG", stdout.getvalue())

    def test_start_daemon_forwards_country(self):
        state = {
            "pid": 4242,
            "host": "127.0.0.1",
            "port": 8080,
            "mode": "auto",
            "country": "SG",
        }
        with mock.patch.object(cli.subprocess, "Popen", return_value=FakeProcess()) as popen:
            with mock.patch.object(cli, "read_state", return_value={}):
                with mock.patch.object(cli, "_wait_for_state", return_value=state):
                    with redirect_stdout(io.StringIO()):
                        code = cli.main(["start", "--daemon", "--country", "SG"])
        self.assertEqual(code, 0)
        command = popen.call_args.args[0]
        self.assertIn("--country", command)
        self.assertEqual(command[command.index("--country") + 1], "SG")

    def test_test_command_with_country(self):
        info = geo.GeoInfo(
            ip="1.2.3.4", country="Singapore", country_code="SG", city="Singapore"
        )
        with mock.patch.object(cli, "read_state", return_value={}):
            with mock.patch.object(cli, "get_geo", return_value=info) as get_geo:
                with redirect_stdout(io.StringIO()) as stdout:
                    code = cli.main(["test", "--country", "SG"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Singapore", output)
        self.assertIn("YES", output)
        self.assertEqual(get_geo.call_args.kwargs["proxy"], "http://127.0.0.1:8080")

    def test_status_with_country_reports_sg(self):
        state = {"pid": 11, "host": "127.0.0.1", "port": 8080, "mode": "auto"}
        direct = geo.GeoInfo(
            ip="203.0.113.5", country="Australia", country_code="AU", city="Sydney"
        )
        proxied = geo.GeoInfo(
            ip="198.51.100.7", country="Singapore", country_code="SG", city="Singapore"
        )
        with mock.patch.object(cli, "read_state", return_value=state):
            with mock.patch.object(cli, "_pid_is_alive", return_value=True):
                with mock.patch.object(cli, "get_geo", side_effect=[direct, proxied]):
                    with mock.patch.object(
                        cli,
                        "get_system_proxy_status",
                        side_effect=system_proxy.SystemProxyError("nope"),
                    ):
                        with redirect_stdout(io.StringIO()) as stdout:
                            code = cli.main(["status", "--country", "SG"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("198.51.100.7", output)
        self.assertIn("YES (SG)", output)

    def test_invalid_country_returns_error(self):
        with redirect_stderr(io.StringIO()) as stderr:
            code = cli.main(["vpn", "list", "--country", "invalid_xyz"])
        self.assertEqual(code, 1)
        self.assertIn("invalid_xyz", stderr.getvalue())


class TestVpnGateMirrorPool(unittest.TestCase):
    def _pool_payload(self):
        return json.dumps(
            {
                "servers": [
                    {
                        "hostname": "sg-good",
                        "ip": "10.0.0.1",
                        "country_code": "SG",
                        "country_name": "Singapore",
                        "score": 100,
                        "ping_ms": 20,
                        "speed_bps": 5_000_000,
                        "num_vpn_sessions": 3,
                        "present_in_latest_source": True,
                        "config": {"path": "/pool/configs/aaa.json"},
                    },
                    {
                        "hostname": "sg-reachable",
                        "ip": "10.0.0.2",
                        "country_code": "SG",
                        "score": 50,
                        "speed_bps": 1000,
                        "tcp_probe": {"status": "reachable"},
                        "config": {"path": "pool/configs/bbb.json"},
                    },
                    {
                        "hostname": "sg-dead",
                        "ip": "10.0.0.3",
                        "country_code": "SG",
                        "present_in_latest_source": False,
                        "tcp_probe": {"status": "unreachable"},
                        "config": {"path": "pool/configs/ccc.json"},
                    },
                    {
                        "hostname": "jp-good",
                        "ip": "10.0.0.4",
                        "country_code": "JP",
                        "present_in_latest_source": True,
                        "config": {"path": "pool/configs/ddd.json"},
                    },
                ]
            }
        )

    def test_fetch_mirror_pool_servers_filters_and_fetches_configs(self):
        config_payload = json.dumps({"openvpn_config_base64": "Q0xJRU5U"})
        calls = []

        def fetcher(url, timeout):
            calls.append(url)
            if url == vpngate.VPNGATE_MIRROR_POOL_URL:
                return self._pool_payload()
            return config_payload

        servers = vpngate.fetch_mirror_pool_servers("SG", fetcher=fetcher)

        self.assertEqual([s.hostname for s in servers], ["sg-good", "sg-reachable"])
        self.assertEqual([s.country_short for s in servers], ["SG", "SG"])
        first = servers[0]
        self.assertEqual(first.country_long, "Singapore")
        self.assertEqual(first.ip, "10.0.0.1")
        self.assertEqual(first.score, 100)
        self.assertEqual(first.ping, 20)
        self.assertEqual(first.speed, 5_000_000)
        self.assertEqual(first.num_vpn_sessions, 3)
        self.assertEqual(first.config_base64, "Q0xJRU5U")
        # The second row falls back to the mirror country name it did not carry.
        self.assertEqual(servers[1].country_long, "Singapore")
        self.assertIn(
            "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/"
            "main/pool/configs/aaa.json",
            calls,
        )
        self.assertIn(
            "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/"
            "main/pool/configs/bbb.json",
            calls,
        )

    def test_fetch_mirror_pool_servers_skips_rows_without_a_config(self):
        payload = json.dumps(
            {
                "servers": [
                    {
                        "hostname": "sg-nocfg",
                        "ip": "10.0.0.1",
                        "country_code": "SG",
                        "present_in_latest_source": True,
                    },
                    {
                        "hostname": "sg-empty",
                        "ip": "10.0.0.2",
                        "country_code": "SG",
                        "present_in_latest_source": True,
                        "config": {"path": "pool/configs/empty.json"},
                    },
                ]
            }
        )

        def fetcher(url, timeout):
            if url == vpngate.VPNGATE_MIRROR_POOL_URL:
                return payload
            return json.dumps({"openvpn_config_base64": ""})

        self.assertEqual(vpngate.fetch_mirror_pool_servers("SG", fetcher=fetcher), [])

    def test_fetch_mirror_pool_servers_is_defensive(self):
        self.assertEqual(
            vpngate.fetch_mirror_pool_servers("SG", fetcher=lambda u, t: "not json"),
            [],
        )
        self.assertEqual(
            vpngate.fetch_mirror_pool_servers(
                "SG", fetcher=lambda u, t: json.dumps({"servers": "nope"})
            ),
            [],
        )

        def boom(url, timeout):
            raise OSError("mirror down")

        self.assertEqual(vpngate.fetch_mirror_pool_servers("SG", fetcher=boom), [])

    def test_fetch_mirror_pool_servers_ranks_live_rows_before_historical(self):
        payload = json.dumps(
            {
                "servers": [
                    {
                        "hostname": "sg-historical",
                        "ip": "10.0.0.1",
                        "country_code": "SG",
                        "score": 9999,
                        "speed_bps": 9_000_000,
                        "present_in_latest_source": False,
                        "tcp_probe": {"status": "reachable"},
                        "config": {"path": "pool/configs/historical.json"},
                    },
                    {
                        "hostname": "sg-live",
                        "ip": "10.0.0.2",
                        "country_code": "SG",
                        "score": 1,
                        "speed_bps": 1,
                        "present_in_latest_source": True,
                        "config": {"path": "pool/configs/live.json"},
                    },
                ]
            }
        )

        def fetcher(url, timeout):
            if url == vpngate.VPNGATE_MIRROR_POOL_URL:
                return payload
            return json.dumps({"openvpn_config_base64": "Q0xJRU5U"})

        servers = vpngate.fetch_mirror_pool_servers("SG", fetcher=fetcher)

        self.assertEqual(
            [s.hostname for s in servers], ["sg-live", "sg-historical"]
        )

    def test_fetch_servers_keeps_primary_servers_ahead_of_mirror_servers(self):
        mirror_server = vpngate.VpnGateServer(
            hostname="mirror", ip="2.2.2.2", score=9999, country_short="SG"
        )
        text = csv_text(csv_row(hostname="csv1", ip="1.1.1.1", score="1", code="SG"))
        with mock.patch.object(vpngate, "fetch_csv", return_value=text):
            with mock.patch.object(
                vpngate, "fetch_mirror_pool_servers", return_value=[mirror_server]
            ):
                servers = vpngate.fetch_servers(country="SG", use_cache=False)
        self.assertEqual([s.hostname for s in servers], ["csv1", "mirror"])

    def test_fetch_servers_falls_back_to_the_mirror_pool(self):
        mirror_server = vpngate.VpnGateServer(
            hostname="sg1", ip="1.1.1.1", score=5, country_short="SG"
        )
        with mock.patch.object(vpngate, "fetch_csv", return_value="# HostName\n"):
            with mock.patch.object(
                vpngate, "fetch_mirror_pool_servers", return_value=[mirror_server]
            ) as mirror:
                servers = vpngate.fetch_servers(country="SG", use_cache=False)
        self.assertEqual([s.hostname for s in servers], ["sg1"])
        mirror.assert_called_once_with("SG", timeout=15.0, limit=8)


class TestPoolCountryVerification(unittest.TestCase):
    def test_verify_country_defaults(self):
        self.assertTrue(pool_module.ProxyPool(country="SG").verify_country)
        self.assertFalse(pool_module.ProxyPool(country="US").verify_country)
        self.assertFalse(
            pool_module.ProxyPool(
                country="SG", sources=(lambda timeout, fetcher: [],)
            ).verify_country
        )
        self.assertFalse(
            pool_module.ProxyPool(
                country="SG", fetcher=lambda url, timeout: ""
            ).verify_country
        )

    def test_refresh_keeps_only_the_verified_country(self):
        def source(timeout, fetcher):
            return [pool_module.Proxy("1.1.1.1", 80), pool_module.Proxy("2.2.2.2", 80)]

        async def fake_check(proxy, timeout=2.5, target=None):
            proxy.latency = 0.1
            return True

        seen = []

        def fake_geo(ip=None, proxy=None, timeout=5.0, use_cache=True):
            seen.append(proxy)
            code = "KR" if "1.1.1.1" in proxy else "SG"
            return geo.GeoInfo(ip="9.9.9.9", country="Somewhere", country_code=code)

        pool = pool_module.ProxyPool(
            country="SG",
            sources=(source,),
            max_proxies=5,
            verify_country=True,
        )
        with mock.patch.object(pool_module, "check_proxy", fake_check):
            with mock.patch.object(geo, "get_geo", side_effect=fake_geo):
                count = asyncio.run(pool.refresh())

        self.assertEqual(count, 1)
        self.assertEqual(pool.get_proxy().host, "2.2.2.2")
        self.assertEqual(
            sorted(seen), ["http://1.1.1.1:80", "http://2.2.2.2:80"]
        )


class TestEmptyVpnCountryHint(unittest.TestCase):
    def test_vpn_list_without_country_servers_prints_fallback(self):
        backend = mock.Mock()
        backend.list_servers.return_value = []
        rows = [{"code": "JP", "name": "Japan", "servers": 12}]
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with mock.patch.object(
                cli, "list_available_countries", return_value=rows
            ) as live:
                with redirect_stdout(io.StringIO()) as stdout:
                    code = cli.main(["vpn", "list", "--country", "SG"])
        output = stdout.getvalue()
        self.assertEqual(code, 1)
        self.assertIn(
            "No SG (Singapore) VPNGate servers available right now.", output
        )
        self.assertIn("Active VPNGate countries right now: JP (12)", output)
        self.assertIn("./us-proxy tor start --country SG", output)
        self.assertIn(
            "./us-proxy start --daemon --country SG --port 10888", output
        )
        live.assert_called_once_with()

    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_start_hint_only_when_no_candidates(self):
        backend = mock.Mock()
        backend.start.side_effect = vpn_backend.VpnBackendError(
            "found 0 candidate servers for SG"
        )
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with mock.patch.object(cli, "read_state", return_value={}):
                with mock.patch.object(
                    cli, "disable_system_proxy", return_value={"service": "Wi-Fi"}
                ):
                    with mock.patch.object(
                        cli, "list_available_countries", return_value=[]
                    ) as live:
                        with redirect_stdout(io.StringIO()) as stdout:
                            with redirect_stderr(io.StringIO()) as stderr:
                                code = cli.main(["vpn", "start", "--country", "SG"])
        self.assertEqual(code, 1)
        self.assertIn("found 0 candidate", stderr.getvalue())
        self.assertIn("./us-proxy tor start --country SG", stdout.getvalue())
        live.assert_called_once_with()


class TestServerAndPoolRegressions(unittest.IsolatedAsyncioTestCase):
    async def test_pipe_propagates_half_close_eof(self):
        reader = make_stream_reader(b"hello")
        writer = FakeWriter()
        eof_called = []
        writer.can_write_eof = lambda: True
        writer.write_eof = lambda: eof_called.append(True)
        await server_module.USProxyServer._pipe(reader, writer)
        self.assertEqual(bytes(writer.data), b"hello")
        self.assertEqual(eof_called, [True])

    async def test_connect_tunnel_completes_on_client_half_close(self):
        async def origin_handler(origin_reader, origin_writer):
            data = await origin_reader.read()
            if data == b"GET / HTTP/1.0\r\n\r\n":
                origin_writer.write(b"HTTP/1.0 200 OK\r\n\r\nEOF-BODY")
            origin_writer.close()
            await origin_writer.wait_closed()

        origin_server = await asyncio.start_server(origin_handler, "127.0.0.1", 0)
        origin_port = origin_server.sockets[0].getsockname()[1]

        with tempfile.TemporaryDirectory() as tmp:
            proxy = server_module.USProxyServer(
                host="127.0.0.1", port=0, mode="direct", state_dir=tmp
            )
            await proxy.start()
            proxy_port = proxy._server.sockets[0].getsockname()[1]
            try:
                client_reader, client_writer = await asyncio.open_connection(
                    "127.0.0.1", proxy_port
                )
                client_writer.write(
                    f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin_port}\r\n\r\n".encode("ascii")
                )
                await client_writer.drain()
                head = await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), 2)
                self.assertIn(b"200 Connection Established", head)

                client_writer.write(b"GET / HTTP/1.0\r\n\r\n")
                client_writer.write_eof()
                await client_writer.drain()
                response = await asyncio.wait_for(client_reader.read(), 2)
                self.assertEqual(response, b"HTTP/1.0 200 OK\r\n\r\nEOF-BODY")
                client_writer.close()
                await client_writer.wait_closed()
            finally:
                await proxy.close()
                origin_server.close()
                await origin_server.wait_closed()

    async def test_connect_cancels_sibling_when_one_pipe_errors(self):
        class NeverEndsReader:
            async def read(self, n):
                await asyncio.sleep(60)
                return b""

        class FailingWriter(FakeWriter):
            def __init__(self):
                super().__init__()
                self._drains = 0

            async def drain(self):
                self._drains += 1
                if self._drains > 1:
                    raise ConnectionResetError("client gone")

        with tempfile.TemporaryDirectory() as tmp:
            server = server_module.USProxyServer(mode="direct", state_dir=tmp)
            up_reader = make_stream_reader(b"data")
            up_writer = FakeWriter()
            client_reader = NeverEndsReader()
            client_writer = FailingWriter()
            request = server_module._parse_request(
                b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
            )
            with mock.patch.object(
                server,
                "_open_upstream",
                new=mock.AsyncMock(return_value=(up_reader, up_writer)),
            ):
                await asyncio.wait_for(
                    server._handle_connect(
                        request, "example.com", 443, client_reader, client_writer
                    ),
                    timeout=1.0,
                )
            self.assertTrue(up_writer.closed)
            self.assertTrue(client_writer.closed)

    async def test_http_over_http_upstream_sends_origin_form_and_brackets_ipv6(self):
        with tempfile.TemporaryDirectory() as tmp:
            pool = pool_module.ProxyPool()
            pool._proxies = [pool_module.Proxy("10.0.0.1", 3128, latency=0.1)]
            server = server_module.USProxyServer(mode="pool", pool=pool, state_dir=tmp)
            up_reader = make_stream_reader(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )
            up_writer = FakeWriter()
            request = server_module._parse_request(
                b"GET http://example.com/page?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"
            )
            client_writer = FakeWriter()
            with mock.patch.object(
                server,
                "_open_upstream",
                new=mock.AsyncMock(return_value=(up_reader, up_writer)),
            ):
                await server._handle_http(request, make_stream_reader(b""), client_writer)

            written = bytes(up_writer.data)
            self.assertTrue(written.startswith(b"GET /page?q=1 HTTP/1.1\r\n"))
            self.assertNotIn(b"GET http://example.com", written)

            upstream = server_module.Upstream("http", "10.0.0.1", 3128, "proxy")
            ipv6_req = server_module._parse_request(
                b"GET http://[::1]:8080/test HTTP/1.1\r\n\r\n"
            )
            ipv6_head = server._build_http_head(ipv6_req, upstream, "::1", 8080, "/test")
            self.assertIn(b"GET /test HTTP/1.1\r\n", ipv6_head)
            self.assertIn(b"Host: [::1]:8080\r\n", ipv6_head)

            tunnel_writer = FakeWriter()
            tunnel_reader = make_stream_reader(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            with mock.patch.object(
                server_module.asyncio,
                "open_connection",
                new=mock.AsyncMock(return_value=(tunnel_reader, tunnel_writer)),
            ):
                await server._http_tunnel("10.0.0.1", 3128, "::1", 8080)
            tunnel_sent = bytes(tunnel_writer.data)
            self.assertIn(b"CONNECT [::1]:8080 HTTP/1.1\r\n", tunnel_sent)
            self.assertIn(b"Host: [::1]:8080\r\n", tunnel_sent)

    async def test_client_write_failure_in_relay_does_not_penalize_upstream(self):
        class BrokenClientWriter(FakeWriter):
            async def drain(self):
                raise BrokenPipeError("client disconnected")

        with tempfile.TemporaryDirectory() as tmp:
            pool = pool_module.ProxyPool()
            p1 = pool_module.Proxy("1.1.1.1", 3128, latency=0.1)
            p2 = pool_module.Proxy("2.2.2.2", 3128, latency=0.2)
            pool._proxies = [p1, p2]
            server = server_module.USProxyServer(mode="pool", pool=pool, state_dir=tmp)
            up_reader = make_stream_reader(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )
            up_writer = FakeWriter()
            open_mock = mock.AsyncMock(return_value=(up_reader, up_writer))
            request = server_module._parse_request(
                b"POST http://example.com/submit HTTP/1.1\r\n"
                b"Host: example.com\r\nContent-Length: 3\r\n\r\n"
            )
            client_writer = BrokenClientWriter()
            with mock.patch.object(server, "_open_upstream", new=open_mock):
                await server._handle_http(
                    request, make_stream_reader(b"abc"), client_writer
                )

            open_mock.assert_awaited_once()
            self.assertEqual(p1.failures, 0)
            self.assertEqual(p2.failures, 0)
            self.assertNotIn(b"502 Bad Gateway", bytes(client_writer.data))

    async def test_ensure_ready_serializes_concurrent_refreshes(self):
        calls = 0

        def source(timeout, fetcher):
            nonlocal calls
            calls += 1
            return [pool_module.Proxy("1.1.1.1", 3128)]

        async def ok_check(proxy, timeout=2.5, target=None):
            await asyncio.sleep(0.02)
            proxy.latency = 0.05
            return True

        pool = pool_module.ProxyPool(sources=(source,), max_proxies=5)
        with mock.patch.object(pool_module, "check_proxy", ok_check):
            results = await asyncio.gather(*(pool.ensure_ready() for _ in range(5)))

        self.assertEqual(calls, 1)
        self.assertEqual(results, [1, 1, 1, 1, 1])


class TestBugfixRegressions(unittest.TestCase):
    @mock.patch.object(cli.sys, "platform", "darwin")  # vpn start/stop/rotate are macOS-only
    def test_vpn_rotate_can_switch_back_to_us_and_resets_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, country="SG")
            backend.state_file.write_text(
                json.dumps({"target_country": "SG", "index": 8, "count": 4}),
                encoding="utf-8",
            )
            with mock.patch.object(backend, "stop", return_value=False):
                with mock.patch.object(
                    backend, "start", return_value={"started": True, "running": True}
                ) as start:
                    backend.rotate(index_next=0, count=4, country="US")
            self.assertEqual(backend.country, "US")
            start.assert_called_once()

        mock_backend = mock.Mock()
        mock_backend.read_state.return_value = {
            "target_country": "SG",
            "index": 8,
            "count": 4,
        }
        mock_backend.rotate.return_value = {
            "running": True,
            "pid": 1,
            "servers": [],
            "index": 0,
            "egress": vpn_backend.EGRESS_US,
            "ip": "47.185.19.135",
        }
        with mock.patch.object(cli, "VpnBackend", return_value=mock_backend) as cls:
            with redirect_stdout(io.StringIO()):
                code = cli.main(["vpn", "rotate", "--country", "US", "--no-killswitch"])
        self.assertEqual(code, 0)
        cls.assert_called_once_with(killswitch=False)
        mock_backend.rotate.assert_called_once_with(
            index_next=0, count=8, country="US"
        )

    def test_status_and_test_handle_wildcard_and_ipv6_hosts(self):
        state_v6 = {"pid": 11, "host": "::1", "port": 8080, "mode": "auto"}
        direct = geo.GeoInfo(ip="203.0.113.5", country_code="AU")
        proxied = geo.GeoInfo(ip="198.51.100.7", country_code="US")
        system = {"service": "Wi-Fi", "web": {}, "secure_web": {}}
        with mock.patch.object(cli, "read_state", return_value=state_v6):
            with mock.patch.object(cli, "_pid_is_alive", return_value=True):
                with mock.patch.object(cli, "get_geo", side_effect=[direct, proxied]) as get_geo:
                    with mock.patch.object(cli, "get_system_proxy_status", return_value=system):
                        with redirect_stdout(io.StringIO()) as stdout:
                            code = cli.main(["status"])
        self.assertEqual(code, 0)
        self.assertIn("RUNNING on [::1]:8080", stdout.getvalue())
        self.assertEqual(get_geo.call_args_list[1].kwargs["proxy"], "http://[::1]:8080")

        with mock.patch.object(cli, "read_state", return_value=state_v6):
            with mock.patch.object(cli, "_pid_is_alive", return_value=True):
                with mock.patch.object(cli, "get_geo", return_value=proxied) as get_geo:
                    with redirect_stdout(io.StringIO()):
                        code = cli.main(["test"])
        self.assertEqual(code, 0)
        self.assertEqual(get_geo.call_args.kwargs["proxy"], "http://[::1]:8080")

        state_wild = {"pid": 11, "host": "0.0.0.0", "port": 8080, "mode": "auto"}
        with mock.patch.object(cli, "read_state", return_value=state_wild):
            with mock.patch.object(cli, "_pid_is_alive", return_value=True):
                with mock.patch.object(cli, "get_geo", side_effect=[direct, proxied]) as get_geo:
                    with mock.patch.object(cli, "get_system_proxy_status", return_value=system):
                        with redirect_stdout(io.StringIO()):
                            code = cli.main(["status"])
        self.assertEqual(code, 0)
        self.assertEqual(
            get_geo.call_args_list[1].kwargs["proxy"], "http://127.0.0.1:8080"
        )

    def test_geo_parse_proxy_rejects_bad_ports_and_brackets_ipv6(self):
        for bad in ("http://127.0.0.1:notaport", "http://127.0.0.1:99999", "http://[::1"):
            with self.subTest(bad=bad):
                with self.assertRaises(geo.GeoLookupError):
                    geo._parse_proxy(bad)

        opener = geo._build_opener("http://[::1]:8080")
        proxy_handler = next(
            h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)
        )
        self.assertEqual(proxy_handler.proxies["http"], "http://[::1]:8080")
        self.assertEqual(proxy_handler.proxies["https"], "http://[::1]:8080")

    def test_build_profile_quotes_paths_with_spaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            spaced = Path(tmp) / "my state dir"
            backend = vpn_backend.VpnBackend(state_dir=spaced)
            profile = backend.build_profile(
                [vpn_server(ip="1.1.1.1")], spaced / "profile.ovpn"
            )
            text = profile.read_text(encoding="utf-8")
        self.assertIn(f'management "{backend.socket_file}" unix', text)
        self.assertIn(f'auth-user-pass "{backend.credentials_file}"', text)

    def test_tor_start_rejects_country_mismatch_and_cleans_up_on_failed_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            popen = mock.Mock()
            sg = tor_backend.TorBackend(
                data_dir=tmp,
                tor_binary="/usr/bin/tor",
                popen=popen,
                country="SG",
                geo_check=lambda url: SG_GEO,
            )
            with mock.patch.object(sg, "wait_until_ready", return_value=77):
                sg.start(timeout=1)
            sg.pid_file.write_text("77\n", encoding="utf-8")

            us = tor_backend.TorBackend(
                data_dir=tmp, tor_binary="/usr/bin/tor", country="US"
            )
            with mock.patch.object(tor_backend, "_pid_alive", return_value=True):
                with mock.patch.object(tor_backend, "_process_name", return_value="tor"):
                    with mock.patch.object(tor_backend, "_port_open", return_value=True):
                        with self.assertRaises(tor_backend.TorError) as caught:
                            us.start()
            self.assertIn("SG", str(caught.exception))
            self.assertIn("tor stop", str(caught.exception))

        with tempfile.TemporaryDirectory() as tmp:
            def launch(cmd, **kwargs):
                Path(tmp, "tor.pid").write_text("88\n", encoding="utf-8")
                return mock.Mock()

            backend = tor_backend.TorBackend(
                data_dir=tmp,
                tor_binary="/usr/bin/tor",
                popen=launch,
                country="US",
                geo_check=lambda url: SG_GEO,
            )
            with mock.patch.object(backend, "wait_until_ready", return_value=88):
                with mock.patch.object(backend, "stop") as stop:
                    with self.assertRaises(tor_backend.TorExitError):
                        backend.start(timeout=0)
            stop.assert_called_once_with()

            matching = tor_backend.TorBackend(
                data_dir=tmp,
                which=lambda name: None,
                country="US",
                geo_check=lambda url: US_GEO,
            )
            info = matching.verify_us_exit(timeout=0)
            self.assertEqual(info.country_code, "US")

    def test_leak_protection_rollback_removes_firewall_before_restoring_dns(self):
        order = []

        class OrderedRunner(SeamPrivilegedRunner):
            def __call__(self, commands):
                if any("-F rules" in cmd[-1] for cmd in commands):
                    order.append("firewall_remove")
                return super().__call__(commands)

        runner = OrderedRunner(rule_count="0\n")
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=runner)
            dns = mock.Mock()
            dns.get_resolvers.return_value = ["192.168.1.1"]
            dns.probe.return_value = True
            dns.resolves.return_value = True

            def set_resolvers(service, servers):
                order.append(("dns", list(servers)))
                return True

            dns.set_resolvers.side_effect = set_resolvers
            completed = SimpleNamespace(
                returncode=0, stdout=LeakProtectionHarness.NETSTAT, stderr=""
            )
            with mock.patch.object(vpn_backend, "osascript_runner", runner):
                with mock.patch.object(
                    vpn_backend.system_proxy,
                    "get_active_service",
                    return_value=LeakProtectionHarness.SERVICE,
                ):
                    with mock.patch.object(vpn_backend, "system_dns", dns):
                        with mock.patch.object(
                            vpn_backend.subprocess, "run", return_value=completed
                        ):
                            with mock.patch.object(
                                backend, "current_remote", return_value=""
                            ):
                                with self.assertRaises(vpn_backend.VpnBackendError):
                                    backend._apply_leak_protection(
                                        {"servers": [{"ip": "47.185.19.135"}]}
                                    )

        self.assertEqual(
            order,
            [
                ("dns", ["1.1.1.1"]),
                "firewall_remove",
                ("dns", ["192.168.1.1"]),
            ],
        )


class TestKillSwitchGapsFound(LeakProtectionHarness):
    """Gaps the adversarial review of the reconnect-keeps-the-anchor work found.

    Each one left ``pf`` rules loaded while ``vpn.state`` said otherwise, or
    the other way round: a cancelled rollback stop forgetting a loaded anchor,
    ``--no-killswitch`` recording OFF over a loaded anchor, a crashed tunnel's
    anchor ignored by the next start, a new ``utun`` never followed, and an
    armed-down state read as "blocked" after a reboot.
    """

    ARMED = {
        "started": True,
        "running": True,
        "pid": 4242,
        "servers": [{"ip": "203.0.113.9", "port": 1194, "proto": "udp"}],
        "server": "203.0.113.9",
        "firewall": True,
        "dns": "1.1.1.1",
        "service": "Wi-Fi",
        "dns_previous": ["192.168.1.1"],
        "tunnel_if": "utun4",
        "boot_id": "1700000000",
    }

    @staticmethod
    def _cancelling(runner_cls=SeamPrivilegedRunner, *, cancel_from=0, cancel_to=None):
        """A runner whose batches ``cancel_from`` .. ``cancel_to`` are cancelled prompts."""

        class Cancelling(runner_cls):
            def __call__(self, commands):
                completed = super().__call__(commands)
                index = len(self.calls) - 1
                if index >= cancel_from and (cancel_to is None or index < cancel_to):
                    return SimpleNamespace(returncode=-128, stdout="", stderr="User canceled. (-128)")
                return completed

        return Cancelling()

    def test_a_cancelled_rollback_stop_keeps_a_loaded_anchor_pending(self):
        # An already-running protected tunnel fails its egress check; the
        # rollback's stop batch (launchctl remove + pfctl -F) is cancelled as
        # one prompt, so the anchor is still loaded.  It used to be recorded
        # as ``firewall: False`` and the next ``vpn stop`` left it in place.
        runner = self._cancelling()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            backend.pid_file.write_text("4242\n")
            backend.write_state(dict(self.ARMED))
            self._patch_dns()
            self._patch_netstat()
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with self.assertRaises(vpn_backend.VpnBackendError):
                    backend._rollback(dict(self.ARMED), "DE rollback: egress is not US")
                state = json.loads(backend.state_file.read_text(encoding="utf-8"))
                with mock.patch.object(vpn_backend, "_process_comm", return_value=FAKE_OPENVPN):
                    status = backend.status(check_egress=False)
                teardown = backend._leak_teardown_commands(state)

        self.assertEqual(len(runner.calls), 1)
        self.assertTrue(state["running"])
        self.assertEqual(state["warning"], vpn_backend.ROLLBACK_INCOMPLETE)
        # Not verified ON, but not forgotten either: pending, with everything
        # the removal and the resolver restore need.
        self.assertIs(state["firewall"], False)
        self.assertIs(state["firewall_cleanup_pending"], True)
        self.assertEqual(state["dns_previous"], ["192.168.1.1"])
        self.assertEqual(state["service"], "Wi-Fi")
        self.assertEqual(state["tunnel_if"], "utun4")
        self.assertEqual(teardown, vpn_backend.firewall.remove_commands(str(backend.state_dir)))
        self.assertEqual(status["warning"], vpn_backend.KILLSWITCH_UNKNOWN)
        self.assertIs(status["firewall_cleanup_pending"], True)

    @staticmethod
    def _removal_batches(runner):
        """Privileged batches that flush the anchor (``pfctl -a ... -F rules``)."""
        return [batch for batch in runner.calls if "-F rules" in json.dumps(batch)]

    def _fresh_start(self, tmp, runner, state=None, **patches):
        """A start on the live seam whose launch brings a fake OpenVPN up."""
        holder = {}
        runner._on_run = lambda batch: holder["backend"].pid_file.write_text("4242\n")
        backend = self._seam(
            tmp, runner, geo_lookup=lambda **kwargs: US_GEO, openvpn=FAKE_OPENVPN
        )
        holder["backend"] = backend
        if state is not None:
            backend.write_state(dict(state))
        dns = self._patch_dns(previous=patches.pop("previous", ("192.168.1.1",)))
        self._patch_netstat()
        with mock.patch.object(vpn_backend, "_pid_alive", return_value=True), \
                mock.patch.object(backend, "_wait_for_exit", return_value=True), \
                mock.patch.object(backend, "current_remote", return_value="203.0.113.9:1194"):
            result = backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        return backend, dns, result

    def test_an_install_that_loads_no_rules_on_a_running_tunnel_rolls_back_clean(self):
        # ``vpn start`` on an already-running protected tunnel: the narrowing
        # install loads no rules and the cleanup flushes the anchor.  The
        # rollback used to re-record the flushed anchor's keys from the old
        # state and warn that the host "stays blocked" with no anchor loaded.
        runner = SeamPrivilegedRunner(rule_count="0\n")
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            backend.pid_file.write_text("4242\n")
            backend.write_state(dict(self.ARMED))
            dns = self._patch_dns()
            self._patch_netstat()
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True), \
                    mock.patch.object(vpn_backend, "_process_comm", return_value=FAKE_OPENVPN), \
                    mock.patch.object(backend, "_wait_for_exit", return_value=True), \
                    mock.patch.object(backend, "current_remote", return_value="203.0.113.9:1194"), \
                    mock.patch.object(
                        backend, "_verify_egress", return_value={"egress": vpn_backend.EGRESS_US}
                    ):
                result = backend.start(timeout=0.05, poll_interval=0.0)
                state = backend.read_state()
                status = backend.status(check_egress=False)

        self.assertFalse(result["running"])
        self.assertIn("no rules", result["error"])
        self.assertEqual(len(self._removal_batches(runner)), 1)
        for key in ("firewall", "firewall_cleanup_pending", "tunnel_if", "dns", "warning"):
            self.assertNotIn(key, state, key)
            self.assertNotIn(key, result, key)
        self.assertEqual(state["stop_reason"], "rollback")
        self.assertNotIn("warning", status)
        self.assertEqual(dns.set_resolvers.call_args_list[-1], mock.call(self.SERVICE, ["192.168.1.1"]))

    def test_a_cancelled_cleanup_of_its_own_install_is_retried_by_the_rollback(self):
        # Fresh start, no anchor before: the install loads no rules and the
        # removal prompt is cancelled.  The rollback's stop batch (the same
        # prompt that ends OpenVPN) retries the removal instead of leaving the
        # anchor pending for a manual ``vpn stop``.
        runner = self._cancelling(cancel_from=2, cancel_to=3)
        runner.rule_count = "0\n"
        with tempfile.TemporaryDirectory() as tmp:
            backend, _dns, result = self._fresh_start(tmp, runner)
            state = backend.read_state()
            teardown = backend._leak_teardown_commands(state)

        self.assertFalse(result["running"])
        self.assertIn("no rules", result["error"])
        self.assertEqual(len(self._removal_batches(runner)), 2)
        self.assertEqual(teardown, [])
        for key in ("firewall", "firewall_cleanup_pending", "tunnel_if", "warning"):
            self.assertNotIn(key, state, key)
        self.assertEqual(state["stop_reason"], "rollback")

    def test_a_flush_also_clears_an_older_pending_cleanup(self):
        # A kept record that is only ``firewall_cleanup_pending`` (an earlier
        # cancelled removal) rides into the start; its install loads no rules
        # and the cleanup flush succeeds, so nothing is pending any more and
        # the next ``vpn stop`` needs no prompt.
        pending = dict(self.ARMED, running=False, started=False, pid=None, firewall_cleanup_pending=True)
        pending.pop("firewall")
        with tempfile.TemporaryDirectory() as tmp:
            runner = SeamPrivilegedRunner(rule_count="0\n")
            backend, _dns, result = self._fresh_start(tmp, runner, state=pending)
            state = backend.read_state()
            teardown = backend._leak_teardown_commands(state)

        self.assertFalse(result["running"])
        self.assertEqual(len(self._removal_batches(runner)), 1)
        self.assertEqual(teardown, [])
        for key in ("firewall", "firewall_cleanup_pending", "boot_id", "warning"):
            self.assertNotIn(key, state, key)

    def test_a_cancelled_rollback_stop_of_an_unprotected_tunnel_still_says_off(self):
        runner = self._cancelling()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            backend.pid_file.write_text("4242\n")
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with self.assertRaises(vpn_backend.VpnBackendError):
                    backend._rollback({"started": True, "running": True, "pid": 4242}, "DE rollback")
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))
        self.assertIs(state["firewall"], False)
        self.assertNotIn("firewall_cleanup_pending", state)

    def test_no_killswitch_on_a_running_protected_tunnel_removes_the_anchor(self):
        # ``vpn start --no-killswitch`` while a protected tunnel is up takes
        # the already-running branch, whose leak-protection pass used to write
        # ``firewall: False`` and leave the anchor loaded.
        runner = SeamPrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN, killswitch=False)
            dns = self._patch_dns()
            self._patch_netstat()
            result = dict(self.ARMED)
            with mock.patch.object(backend, "current_remote", return_value=""):
                backend._apply_leak_protection(result)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))

        remove = vpn_backend.firewall.remove_commands(str(backend.state_dir))
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0][: len(remove)], remove)
        self.assertIs(result["firewall"], False)
        self.assertIs(state["firewall"], False)
        self.assertNotIn("firewall_cleanup_pending", state)
        self.assertNotIn("boot_id", state)
        # The tunnel keeps running with its in-tunnel resolver; the ISP's
        # resolvers come back only with the stop.
        self.assertEqual(state["dns_previous"], ["192.168.1.1"])
        dns.set_resolvers.assert_called_once_with(self.SERVICE, ["1.1.1.1"])

    def test_no_killswitch_removal_that_is_cancelled_stays_pending(self):
        runner = self._cancelling()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN, killswitch=False)
            self._patch_dns()
            self._patch_netstat()
            result = dict(self.ARMED)
            with mock.patch.object(backend, "current_remote", return_value=""):
                with self.assertRaises(vpn_backend.VpnBackendError):
                    backend._apply_leak_protection(result)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))
        self.assertIs(state["firewall_cleanup_pending"], True)
        self.assertIs(state["firewall"], True)

    def test_a_crashed_protected_tunnel_is_recorded_lost_before_the_next_start(self):
        # OpenVPN died with no stop recorded: ``vpn.state`` still says running.
        # The next start used to ignore the anchor that is still loaded (the
        # kept-protection lookup skips a "running" state).
        runner = SeamPrivilegedRunner()
        seen = {}
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN)
            backend.write_state(dict(self.ARMED, pid=999999))

            def halt(*args, **kwargs):
                seen["kept"] = backend._kept_protection(backend.read_state())
                seen["state"] = backend.read_state()
                raise vpn_backend.VpnBackendError("halt")

            with mock.patch.object(backend, "_launch_and_verify", side_effect=halt):
                with self.assertRaises(vpn_backend.VpnBackendError):
                    backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)

        self.assertEqual(seen["state"]["stop_reason"], "lost")
        self.assertFalse(seen["state"]["running"])
        self.assertEqual(seen["state"]["warning"], vpn_backend.KILLSWITCH_ARMED_DOWN)
        self.assertIs(seen["kept"]["firewall"], True)
        self.assertEqual(seen["kept"]["dns_previous"], ["192.168.1.1"])
        self.assertEqual(seen["kept"]["tunnel_if"], "utun4")
        self.assertEqual(seen["kept"]["servers"], self.ARMED["servers"])
        self.assertEqual(runner.calls, [])  # nothing privileged ran before the dial

    def test_a_crashed_tunnel_with_no_killswitch_wanted_loses_its_anchor_first(self):
        runner = SeamPrivilegedRunner()
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, openvpn=FAKE_OPENVPN, killswitch=False)
            backend.write_state(dict(self.ARMED, pid=999999))
            dns = self._patch_dns()
            with mock.patch.object(backend, "_launch_and_verify", side_effect=vpn_backend.VpnBackendError("halt")):
                with self.assertRaises(vpn_backend.VpnBackendError):
                    backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))
        self.assertEqual(runner.calls[0][:1], vpn_backend.firewall.remove_commands(str(backend.state_dir)))
        dns.set_resolvers.assert_called_once_with(self.SERVICE, ["192.168.1.1"])
        for key in ("firewall", "dns", "dns_previous", "tunnel_if", "service", "boot_id"):
            self.assertNotIn(key, state)

    def _reconnect_on_a_new_utun(self, runner):
        """A reconnect whose replacement tunnel lands on utun5, not the kept utun4."""
        holder = {}
        anchors = []

        def on_run(batch):
            text = " ".join(" ".join(command) for command in batch)
            if "launchctl submit" in text:
                holder["backend"].pid_file.write_text("4242\n")
            if "pfctl" in text and "-F rules" not in text:
                anchors.append(holder["backend"].anchor_file.read_text(encoding="utf-8"))

        runner._on_run = on_run
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._seam(tmp, runner, geo_lookup=lambda **kwargs: US_GEO, openvpn=FAKE_OPENVPN)
            holder["backend"] = backend
            backend.write_state(
                {
                    "running": False,
                    "stop_reason": "lost",
                    "firewall": True,
                    "tunnel_if": "utun4",
                    "dns": "1.1.1.1",
                    "service": self.SERVICE,
                    "dns_previous": ["192.168.1.1"],
                    "servers": [{"ip": "203.0.113.9", "port": 1194, "proto": "udp"}],
                    "server": "203.0.113.9",
                    "boot_id": "1700000000",
                }
            )
            dns = self._patch_dns()
            self._patch_netstat(self.NETSTAT.replace("utun4", "utun5"))
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(backend, "_wait_for_exit", return_value=True):
                    with mock.patch.object(backend, "current_remote", return_value=""):
                        result = backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
            state = json.loads(backend.state_file.read_text(encoding="utf-8"))
        return backend, result, state, anchors, dns

    def test_a_kept_anchor_follows_the_new_tunnel_interface(self):
        runner = SeamPrivilegedRunner()
        backend, result, state, anchors, dns = self._reconnect_on_a_new_utun(runner)
        install = vpn_backend.firewall.install_commands(str(backend.anchor_file), str(backend.state_dir))
        # 1. the launch batch widens the kept anchor on the OLD utun;
        # 2. the new tunnel came up on utun5, so the anchor is re-rendered for
        #    it (old + new relays) BEFORE the egress check;
        # 3. the verified tunnel narrows it to its live relay.
        self.assertEqual(len(runner.calls), 3)
        self.assertEqual(runner.calls[0][: len(install)], install)
        self.assertEqual(runner.calls[1], install)
        self.assertEqual(runner.calls[2], install)
        self.assertEqual(anchors[0], vpn_backend.firewall.anchor_rules("utun4", ["203.0.113.9", "1.1.1.1"]))
        self.assertEqual(anchors[1], vpn_backend.firewall.anchor_rules("utun5", ["203.0.113.9", "1.1.1.1"]))
        self.assertEqual(anchors[2], vpn_backend.firewall.anchor_rules("utun5", ["1.1.1.1"]))
        self.assertTrue(result["running"])
        self.assertIs(result["firewall"], True)
        self.assertEqual(result["tunnel_if"], "utun5")
        self.assertEqual(state["tunnel_if"], "utun5")
        self.assertEqual(state["boot_id"], "1700000000")
        self.assertEqual(state["dns_previous"], ["192.168.1.1"])  # never re-captured
        dns.get_resolvers.assert_not_called()

    def test_a_failed_anchor_refresh_rolls_back_closed(self):
        # The launch runs, the refresh prompt is cancelled, the rollback's stop runs.
        runner = self._cancelling(cancel_from=1, cancel_to=2)
        backend, result, state, anchors, dns = self._reconnect_on_a_new_utun(runner)
        self.assertFalse(result["running"])
        self.assertIn("refreshing the kill switch", result["error"])
        self.assertIs(result["firewall"], True)
        self.assertEqual(result["warning"], vpn_backend.KILLSWITCH_ARMED_DOWN)
        self.assertIs(state["firewall"], True)
        self.assertEqual(state["dns_previous"], ["192.168.1.1"])
        self.assertNotIn("-F rules", json.dumps(runner.calls))
        dns.set_resolvers.assert_not_called()

    def test_status_after_a_reboot_reports_the_kill_switch_as_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=busy_runner)
            backend.write_state(dict(self.ARMED, running=False, pid=None, warning=vpn_backend.KILLSWITCH_ARMED_DOWN))
            with mock.patch.object(vpn_backend, "_boot_id", return_value="1700000000"):
                same_boot = backend.status(check_egress=False)
            with mock.patch.object(vpn_backend, "_boot_id", return_value="1700099999"):
                rebooted = backend.status(check_egress=False)
            with mock.patch.object(vpn_backend, "_boot_id", return_value=""):
                unknown_host = backend.status(check_egress=False)
        # Same boot: the anchor is loaded and the host is blocked, as recorded.
        self.assertEqual(same_boot["warning"], vpn_backend.KILLSWITCH_ARMED_DOWN)
        self.assertIs(same_boot["firewall"], True)
        self.assertNotIn("firewall_cleanup_pending", same_boot)
        # After a reboot pf is off and nothing is verified: say so, and keep
        # the removal pending so ``vpn stop`` still cleans up.
        self.assertEqual(rebooted["warning"], vpn_backend.KILLSWITCH_UNKNOWN)
        self.assertIs(rebooted["firewall_cleanup_pending"], True)
        # A host that cannot report its boot time keeps the recorded verdict.
        self.assertEqual(unknown_host["warning"], vpn_backend.KILLSWITCH_UNKNOWN)

    def test_boot_id_parses_sysctl_and_degrades_to_empty(self):
        done = SimpleNamespace(returncode=0, stdout=self.BOOTTIME, stderr="")
        with mock.patch.object(vpn_backend.subprocess, "run", return_value=done):
            self.assertEqual(vpn_backend._boot_id(), "1700000000")
        with mock.patch.object(vpn_backend.subprocess, "run", side_effect=OSError("no sysctl")):
            self.assertEqual(vpn_backend._boot_id(), "")
        with mock.patch.object(vpn_backend.subprocess, "run", return_value=SimpleNamespace(stdout="garbage")):
            self.assertEqual(vpn_backend._boot_id(), "")

    def test_overlong_relay_hosts_are_skipped_not_written(self):
        # DNS allows 253 characters; OpenVPN refuses config lines over 256
        # bytes and the sanitizer drops lines over 240, so such a relay could
        # only ever yield a profile without its ``remote`` (and be retried
        # first on every start).
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            long_name = "a" * 121 + ".opengw.net"
            with self.assertRaises(vpn_backend.VpnBackendError) as caught:
                backend.server_endpoint(vpn_server(ip="1.1.1.1", hostname=long_name))
            self.assertIn("invalid hostname", str(caught.exception))
            ok_name = "b" * 100 + ".opengw.net"
            endpoint = backend.server_endpoint(vpn_server(ip="1.1.1.1", hostname=ok_name))
            self.assertEqual(endpoint["hostname"], ok_name)
            profile = Path(tmp) / "p.ovpn"
            backend.build_profile([vpn_server(ip="9.9.9.9", hostname=ok_name)], profile)
            for line in profile.read_text(encoding="utf-8").splitlines():
                self.assertLessEqual(len(line.encode("utf-8")), 240, line[:60])


if __name__ == "__main__":
    unittest.main()
