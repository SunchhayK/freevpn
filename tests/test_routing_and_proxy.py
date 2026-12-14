"""Offline tests for split routing, proxy stats, the proxy server's SOCKS5 /
auth / local endpoints, pool backoff and cache, geo consensus and the
``route`` / ``proxy-stats`` / ``geo-check`` commands.

Every network peer is an asyncio server on 127.0.0.1 started by the test, and
geolocation providers are replaced with fakes, so nothing leaves the machine.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import io
import json
import socket
import struct
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

from us_proxy import geo, pool as pool_mod, proxy_stats, routing, server
from us_proxy.commands import route_cmd
from us_proxy.pool import Proxy, ProxyPool
from us_proxy.proxy_stats import ProxyStats
from us_proxy.routing import RuleSet, RulesError, parse_rule
from us_proxy.server import USProxyServer

IO_TIMEOUT = 5.0


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _ipv6_available() -> bool:
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::1", 0))
    except OSError:
        return False
    return True


HAS_IPV6 = _ipv6_available()


class FakeWriter:
    """Minimal ``StreamWriter`` stand-in that records what was written."""

    def __init__(self, peer: Optional[Tuple[str, int]] = ("127.0.0.1", 50000)) -> None:
        self.data = bytearray()
        self.peer = peer
        self.closed = False

    def write(self, chunk: bytes) -> None:
        self.data += chunk

    async def drain(self) -> None:
        return None

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        return self.peer if name == "peername" else default

    def close(self) -> None:
        self.closed = True

    @property
    def status(self) -> int:
        return int(bytes(self.data).split(b" ", 2)[1])

    @property
    def body(self) -> bytes:
        return bytes(self.data).split(b"\r\n\r\n", 1)[1]


class Origin:
    """Echo or tiny HTTP origin bound to a loopback address."""

    def __init__(self, kind: str = "echo", host: str = "127.0.0.1") -> None:
        self.kind = kind
        self.host = host
        self.server: Optional[asyncio.AbstractServer] = None
        self.requests: List[bytes] = []

    async def __aenter__(self) -> "Origin":
        self.server = await asyncio.start_server(self._handle, self.host, 0)
        return self

    async def __aexit__(self, *exc: Any) -> None:
        assert self.server is not None
        self.server.close()
        await self.server.wait_closed()

    @property
    def port(self) -> int:
        assert self.server is not None
        return self.server.sockets[0].getsockname()[1]

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if self.kind == "http":
                head = await reader.readuntil(b"\r\n\r\n")
                self.requests.append(head)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                await writer.drain()
            else:
                while True:
                    chunk = await reader.read(4096)
                    if not chunk:
                        break
                    writer.write(chunk)
                    await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()


class FakeUpstreamProxy(Origin):
    """HTTP proxy that answers CONNECT with 200 and then echoes the tunnel."""

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            self.requests.append(head)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    break
                writer.write(b"up:" + chunk)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


async def _read_response(reader: asyncio.StreamReader) -> Tuple[int, Dict[str, str], bytes]:
    raw = await asyncio.wait_for(reader.read(), IO_TIMEOUT)
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return status, headers, body


def _socks_target(host: str, port: int) -> bytes:
    try:
        packed = socket.inet_pton(socket.AF_INET, host)
        address = b"\x01" + packed
    except OSError:
        try:
            address = b"\x04" + socket.inet_pton(socket.AF_INET6, host)
        except OSError:
            name = host.encode()
            address = b"\x03" + bytes([len(name)]) + name
    return address + struct.pack(">H", port)


# ---------------------------------------------------------------------------
# routing
# ---------------------------------------------------------------------------


class ParseRuleTests(unittest.TestCase):
    def test_shape_inference(self) -> None:
        cases = {
            "example.com": ("suffix", "example.com"),
            ".example.com": ("suffix", "example.com"),
            "=api.example.com": ("exact", "api.example.com"),
            "*.ads.test": ("wildcard", "*.ads.test"),
            "cdn?.test": ("wildcard", "cdn?.test"),
            "10.0.0.0/8": ("cidr", "10.0.0.0/8"),
            "1.2.3.4": ("cidr", "1.2.3.4/32"),
            "::1": ("cidr", "::1/128"),
            "[2001:db8::1]": ("cidr", "2001:db8::1/128"),
            "port:22": ("port", "22-22"),
            "port:8000-8100": ("port", "8000-8100"),
        }
        for token, (kind, value) in cases.items():
            with self.subTest(token=token):
                rule = parse_rule("direct", token)
                self.assertEqual((rule.kind, rule.value), (kind, value))

    def test_explicit_prefixes(self) -> None:
        self.assertEqual(parse_rule("proxy", "exact:Example.COM.").kind, "exact")
        self.assertEqual(parse_rule("proxy", "exact:Example.COM.").value, "example.com")
        self.assertEqual(parse_rule("proxy", "suffix:example.com").kind, "suffix")
        self.assertEqual(parse_rule("proxy", "wildcard:a*").kind, "wildcard")
        self.assertEqual(parse_rule("proxy", "cidr:192.168.0.0/16").kind, "cidr")
        self.assertEqual(parse_rule("proxy", "ip:::1").value, "::1/128")
        self.assertEqual(parse_rule("proxy", "PORT:443").kind, "port")

    def test_ipv4_mapped_rule_matches_ipv4_and_mapped_destinations(self) -> None:
        rule = parse_rule("block", "::ffff:10.1.2.3")
        self.assertEqual(rule.value, "10.1.2.3/32")
        rules = RuleSet([rule], builtin=False)
        self.assertEqual(rules.action("10.1.2.3", 80), "block")
        self.assertEqual(rules.action("::ffff:10.1.2.3", 80), "block")

    def test_patterns_and_describe(self) -> None:
        self.assertEqual(parse_rule("direct", "=a.test").pattern, "=a.test")
        self.assertEqual(parse_rule("direct", "a.test").pattern, ".a.test")
        self.assertEqual(parse_rule("direct", "port:22").pattern, "port:22")
        self.assertEqual(parse_rule("direct", "port:1-2").pattern, "port:1-2")
        self.assertEqual(parse_rule("block", "x.test", line=7).describe(), "block .x.test (line 7)")
        self.assertIn("built-in", parse_rule("direct", "x.test", builtin=True).describe())
        self.assertEqual(parse_rule("direct", "x.test").describe(), "direct .x.test (rule)")
        self.assertEqual(
            parse_rule("block", "x.test", line=3).to_dict(),
            {"action": "block", "kind": "suffix", "pattern": ".x.test", "line": 3, "builtin": False},
        )

    def test_invalid_rules(self) -> None:
        bad = [
            ("allow", "x.test"),
            ("proxy", ""),
            ("proxy", "port:"),
            ("proxy", "port:abc"),
            ("proxy", "port:0"),
            ("proxy", "port:70000"),
            ("proxy", "port:90-80"),
            ("proxy", "cidr:not-an-ip"),
            ("proxy", "10.0.0.0/33"),
            ("proxy", "=*.x.test"),
            ("proxy", "suffix:a*"),
            ("proxy", "bad host!"),
        ]
        for action, token in bad:
            with self.subTest(action=action, token=token):
                with self.assertRaises(RulesError):
                    parse_rule(action, token)


class RuleSetTests(unittest.TestCase):
    TEXT = """
        # comment line
        block   ads.example.com, *.doubleclick.net   # trailing comment
        direct  =intranet.corp   10.20.0.0/16
        direct  port:22 port:6000-6010
        proxy   192.168.50.0/24
        default direct
    """

    def setUp(self) -> None:
        self.rules = RuleSet.parse(self.TEXT, source="test.rules")

    def test_parse(self) -> None:
        self.assertEqual(len(self.rules), 7)
        self.assertEqual(self.rules.default, "direct")
        self.assertEqual(self.rules.source, "test.rules")
        self.assertEqual(self.rules.rules[0].line, 3)

    def test_suffix_rule(self) -> None:
        self.assertEqual(self.rules.action("ads.example.com", 443), "block")
        self.assertEqual(self.rules.action("x.ads.example.com", 443), "block")
        self.assertEqual(self.rules.action("ADS.Example.com.", 443), "block")
        self.assertEqual(self.rules.action("badads.example.com", 443), "direct")
        self.assertEqual(self.rules.action("example.com", 443), "direct")

    def test_wildcard_rule(self) -> None:
        self.assertEqual(self.rules.action("g.doubleclick.net", 80), "block")
        # "*.x" needs a label before the dot.
        self.assertEqual(self.rules.action("doubleclick.net", 80), "direct")

    def test_exact_rule(self) -> None:
        self.assertEqual(self.rules.decide("intranet.corp", 80).rule.kind, "exact")
        self.assertIsNone(self.rules.decide("a.intranet.corp", 80).rule)

    def test_cidr_and_ip_rules(self) -> None:
        decision = self.rules.decide("10.20.3.4", 80)
        self.assertEqual(decision.action, "direct")
        self.assertEqual(decision.rule.value, "10.20.0.0/16")
        # A user rule wins over the built-in private bypass.
        self.assertEqual(self.rules.action("192.168.50.9", 80), "proxy")
        # CIDR rules never match host names (no local DNS).
        self.assertIsNone(RuleSet([parse_rule("block", "1.2.3.0/24")], builtin=False)
                          .decide("one.two", 80).rule)

    def test_suffix_never_matches_ip_literal(self) -> None:
        rules = RuleSet([parse_rule("block", "suffix:1.1")], builtin=False)
        self.assertEqual(rules.action("1.1.1.1", 80), "proxy")

    def test_port_rules(self) -> None:
        self.assertEqual(self.rules.decide("anything.test", 22).rule.pattern, "port:22")
        self.assertEqual(self.rules.decide("anything.test", 6005).rule.pattern, "port:6000-6010")
        self.assertIsNone(self.rules.decide("anything.test", 6011).rule)

    def test_builtin_bypass(self) -> None:
        rules = RuleSet()
        for host in ("localhost", "printer.local", "127.0.0.1", "10.1.1.1", "172.16.5.5",
                     "192.168.1.1", "169.254.1.1", "100.64.0.1", "::1", "[::1]", "fd00::1",
                     "fe80::1%en0"):
            with self.subTest(host=host):
                decision = rules.decide(host, 443)
                self.assertEqual(decision.action, "direct")
                self.assertTrue(decision.rule.builtin)
        for host in ("example.com", "8.8.8.8", "2001:4860::8888", "172.32.0.1"):
            with self.subTest(host=host):
                self.assertEqual(rules.decide(host, 443).action, "proxy")
        self.assertEqual(RuleSet(builtin=False).action("10.1.1.1", 80), "proxy")
        self.assertEqual(RuleSet(builtin=False).builtin_rules, [])

    def test_user_rule_overrides_builtin(self) -> None:
        rules = RuleSet.parse("proxy 10.9.0.0/16")
        self.assertEqual(rules.action("10.9.1.1", 80), "proxy")
        self.assertEqual(rules.action("10.8.1.1", 80), "direct")

    def test_parse_errors_carry_line_and_source(self) -> None:
        cases = [
            ("proxy example.com\nfrobnicate x.test\n", 2, "unknown action"),
            ("default\n", 1, "default proxy|direct|block"),
            ("default allow\n", 1, "default proxy|direct|block"),
            ("default proxy extra\n", 1, "default proxy|direct|block"),
            ("\n\nblock\n", 3, "needs a pattern"),
            ("direct port:99999\n", 1, "out of range"),
        ]
        for text, line, fragment in cases:
            with self.subTest(text=text):
                with self.assertRaises(RulesError) as ctx:
                    RuleSet.parse(text, source="r.txt")
                self.assertEqual(ctx.exception.line, line)
                self.assertIn(fragment, str(ctx.exception))
                self.assertTrue(str(ctx.exception).startswith(f"r.txt:{line}: "))
        with self.assertRaises(RulesError) as ctx:
            RuleSet.parse("bogus x\n")
        self.assertTrue(str(ctx.exception).startswith("line 1: "))

    def test_bad_default_constructor(self) -> None:
        with self.assertRaises(RulesError):
            RuleSet(default="allow")

    def test_from_file_and_load_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.txt"
            path.write_text("block evil.test\n", encoding="utf-8")
            rules = routing.load_rules(path)
            self.assertEqual(rules.source, str(path))
            self.assertEqual(rules.action("www.evil.test", 443), "block")
            with self.assertRaises(RulesError):
                RuleSet.from_file(Path(tmp) / "missing.txt")
        empty = routing.load_rules(None, builtin=False)
        self.assertEqual((len(empty), empty.builtin, empty.source), (0, False, None))

    def test_to_dict(self) -> None:
        payload = self.rules.to_dict()
        self.assertEqual(payload["default"], "direct")
        self.assertEqual(len(payload["rules"]), 7)
        json.dumps(payload)

    def test_explain(self) -> None:
        rows = routing.explain(self.rules, [("ads.example.com", 443), ("nowhere.test", 80)])
        self.assertEqual(rows[0]["host"], "ads.example.com")
        self.assertEqual(rows[0]["action"], "block")
        self.assertEqual(rows[0]["rule"]["pattern"], ".ads.example.com")
        self.assertIn("line 3", rows[0]["reason"])
        self.assertEqual(rows[1], {"host": "nowhere.test", "port": 80, "action": "direct",
                                   "rule": None, "reason": "default"})


class PacTests(unittest.TestCase):
    def test_pac_mirrors_rules(self) -> None:
        rules = RuleSet.parse(
            "block ads.test\n"
            "direct =exact.test *.wild.test 10.0.0.0/8 2001:db8::1 2001:db8::/32\n"
            "direct port:22 port:8000-8100\n"
            "default proxy\n",
            builtin=False,
        )
        pac = rules.to_pac("127.0.0.1", 8080)
        self.assertIn("function FindProxyForURL(url, host)", pac)
        self.assertIn('if ((!v4 && suffix("ads.test"))) return "PROXY 127.0.0.1:8080";', pac)
        self.assertIn('if (host === "exact.test") return "DIRECT";', pac)
        self.assertIn('if (shExpMatch(host, "*.wild.test")) return "DIRECT";', pac)
        self.assertIn('if (in4("10.0.0.0", 8)) return "DIRECT";', pac)
        self.assertIn('if (host === "2001:db8::1") return "DIRECT";', pac)
        self.assertIn("// skipped (not expressible in PAC): direct 2001:db8::/32", pac)
        self.assertIn('if (port === 22) return "DIRECT";', pac)
        self.assertIn('if ((port >= 8000 && port <= 8100)) return "DIRECT";', pac)
        self.assertTrue(pac.rstrip().endswith('return "PROXY 127.0.0.1:8080";\n}'))
        self.assertEqual(pac.count("{"), pac.count("}"))

    def test_pac_default_direct_and_ipv6_proxy_host(self) -> None:
        pac = RuleSet.parse("default direct", builtin=False).to_pac("::1", 3128)
        self.assertTrue(pac.rstrip().endswith('return "DIRECT";\n}'))
        pac = RuleSet.parse("block x.test", builtin=False).to_pac("::1", 3128)
        self.assertIn('"PROXY [::1]:3128"', pac)

    def test_pac_includes_builtins(self) -> None:
        pac = RuleSet().to_pac("127.0.0.1", 8080)
        self.assertIn('in4("192.168.0.0", 16)', pac)
        self.assertIn('suffix("local")', pac)


# ---------------------------------------------------------------------------
# proxy stats
# ---------------------------------------------------------------------------


class ProxyStatsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = [1000.0]
        self.stats = ProxyStats(clock=lambda: self.now[0])

    def test_connections(self) -> None:
        self.stats.connection_opened()
        self.stats.connection_opened()
        self.stats.connection_closed()
        self.stats.connection_closed()
        self.stats.connection_closed()  # never negative
        snap = self.stats.snapshot()
        self.assertEqual(snap["connections"], {"active": 0, "total": 2})

    def test_requests_routes_bytes(self) -> None:
        for kind in ("http", "connect", "connect", "socks", "local", "custom"):
            self.stats.request(kind)
        for action in ("proxy", "direct", "block", "block"):
            self.stats.routed(action)
        self.stats.add_up(10)
        self.stats.add_up(5)
        self.stats.add_down(7)
        snap = self.stats.snapshot()
        self.assertEqual(snap["requests"], {"http": 1, "connect": 2, "socks": 1, "local": 1, "custom": 1})
        self.assertEqual(snap["routes"], {"proxy": 1, "direct": 1, "block": 2})
        self.assertEqual(snap["bytes"], {"up": 15, "down": 7})

    def test_upstreams(self) -> None:
        self.stats.upstream_ok("tor")
        self.now[0] = 1005.0
        self.stats.upstream_failed("tor", "x" * 500)
        self.stats.upstream_failed("proxy 1.2.3.4:80")
        snap = self.stats.snapshot()
        self.assertEqual(snap["upstreams"]["tor"]["success"], 1)
        self.assertEqual(snap["upstreams"]["tor"]["failure"], 1)
        self.assertEqual(len(snap["upstreams"]["tor"]["last_error"]), 200)
        self.assertEqual(snap["upstreams"]["tor"]["last_used"], 1005.0)
        self.assertIsNone(snap["upstreams"]["proxy 1.2.3.4:80"]["last_error"])

    def test_upstream_table_is_capped(self) -> None:
        self.stats.upstream_ok("busy")
        self.stats.upstream_ok("busy")
        for index in range(proxy_stats.MAX_UPSTREAMS + 10):
            self.now[0] += 1
            self.stats.upstream_ok(f"p{index}")
        self.assertEqual(len(self.stats.upstreams), proxy_stats.MAX_UPSTREAMS)
        self.assertIn("busy", self.stats.upstreams)
        self.assertNotIn("p0", self.stats.upstreams)

    def test_snapshot_is_detached_and_json(self) -> None:
        self.stats.upstream_ok("tor")
        self.stats.failovers = 2
        self.stats.errors = 1
        self.stats.auth_failures = 3
        self.now[0] = 1012.5
        snap = self.stats.snapshot()
        self.assertEqual(snap["uptime"], 12.5)
        self.assertEqual(snap["started_at"], 1000.0)
        self.assertEqual((snap["failovers"], snap["errors"], snap["auth_failures"]), (2, 1, 3))
        snap["requests"]["http"] = 99
        snap["upstreams"]["tor"]["success"] = 99
        self.assertEqual(self.stats.requests["http"], 0)
        self.assertEqual(self.stats.upstreams["tor"]["success"], 1)
        json.dumps(snap)


# ---------------------------------------------------------------------------
# server helpers
# ---------------------------------------------------------------------------


class ServerHelperTests(unittest.TestCase):
    def test_split_host_port(self) -> None:
        split = server._split_host_port
        self.assertEqual(split("example.com:8443", 443), ("example.com", 8443))
        self.assertEqual(split("example.com", 443), ("example.com", 443))
        self.assertEqual(split("[::1]:8080", 443), ("::1", 8080))
        self.assertEqual(split("[::1]", 443), ("::1", 443))
        self.assertEqual(split("[::1]:x", 443), ("::1", 443))
        # A bare IPv6 literal must not lose its last group as a "port".
        self.assertEqual(split("::1", 443), ("::1", 443))
        self.assertEqual(split("2001:db8::1", 80), ("2001:db8::1", 80))
        self.assertEqual(split("", 80), ("", 80))
        self.assertEqual(split(":443", 80), ("", 443))

    def test_parse_credentials(self) -> None:
        self.assertIsNone(server.parse_credentials(None))
        self.assertIsNone(server.parse_credentials(""))
        self.assertEqual(server.parse_credentials("u:p:q"), ("u", "p:q"))
        self.assertEqual(server.parse_credentials(("u", "")), ("u", ""))
        for bad in ("nopass", ":p", "u:" + "x" * 256):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    server.parse_credentials(bad)

    def test_is_self(self) -> None:
        proxy = USProxyServer(host="127.0.0.1", port=8080, mode="direct")
        self.assertTrue(proxy._is_self("127.0.0.1", 8080))
        self.assertTrue(proxy._is_self("localhost", 8080))
        self.assertTrue(proxy._is_self("[::1]", 8080))
        self.assertTrue(proxy._is_self("0.0.0.0", 8080))
        self.assertTrue(proxy._is_self("::", 8080))
        self.assertFalse(proxy._is_self("127.0.0.1", 8081))
        self.assertFalse(proxy._is_self("192.168.1.2", 8080))
        wide = USProxyServer(host="0.0.0.0", port=8080, mode="direct")
        self.assertTrue(wide._is_self("192.168.1.2", 8080))
        self.assertFalse(wide._is_self("8.8.8.8", 8080))

    def test_bad_mode(self) -> None:
        with self.assertRaises(ValueError):
            USProxyServer(mode="warp")

    def test_rules_path_is_loaded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.txt"
            path.write_text("block x.test\n", encoding="utf-8")
            proxy = USProxyServer(mode="direct", rules=path)
            self.assertEqual(proxy.rules.action("x.test", 80), "block")

    def test_fetch_stats_with_fake_opener(self) -> None:
        seen: List[str] = []

        class Response(io.BytesIO):
            def __enter__(self) -> "Response":
                return self

            def __exit__(self, *exc: Any) -> None:
                self.close()

        class Opener:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload

            def open(self, url: str, timeout: float) -> Response:
                seen.append(url)
                return Response(self.payload)

        data = server.fetch_stats("0.0.0.0", 9000, opener=Opener(b'{"ok": 1}'))
        self.assertEqual(data, {"ok": 1})
        server.fetch_stats("::", 9000, opener=Opener(b"{}"))
        server.fetch_stats("::1", 9000, opener=Opener(b"{}"))
        self.assertEqual(seen, [
            "http://127.0.0.1:9000/__us-proxy/stats",
            "http://[::1]:9000/__us-proxy/stats",
            "http://[::1]:9000/__us-proxy/stats",
        ])
        with self.assertRaises(ValueError):
            server.fetch_stats(opener=Opener(b"[1, 2]"))


class LocalEndpointUnitTests(unittest.IsolatedAsyncioTestCase):
    """``_serve_local`` driven directly, so the peer address can be faked."""

    def make(self, **kwargs: Any) -> USProxyServer:
        with tempfile.TemporaryDirectory() as tmp:
            return USProxyServer(mode="direct", state_dir=tmp, **kwargs)

    async def serve(self, proxy: USProxyServer, raw: str, peer: Tuple[str, int]) -> FakeWriter:
        writer = FakeWriter(peer)
        request = server._parse_request(raw.encode("latin-1"))
        handled = await proxy._serve_local(request, writer)
        self.assertTrue(handled)
        return writer

    async def test_stats_requires_auth_for_remote_peers(self) -> None:
        proxy = self.make(auth="u:p")
        raw = "GET /__us-proxy/stats HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"
        remote = await self.serve(proxy, raw, ("192.0.2.10", 4000))
        self.assertEqual(remote.status, 401)
        self.assertIn(b'WWW-Authenticate: Basic realm="us-proxy"', bytes(remote.data))
        self.assertEqual(proxy.stats.auth_failures, 1)

        local = await self.serve(proxy, raw, ("127.0.0.1", 4000))
        self.assertEqual(local.status, 200)
        self.assertIn("connections", json.loads(local.body))

        token = base64.b64encode(b"u:p").decode()
        for header in ("Authorization", "Proxy-Authorization"):
            with self.subTest(header=header):
                authed = await self.serve(
                    proxy,
                    raw.replace("\r\n\r\n", f"\r\n{header}: Basic {token}\r\n\r\n"),
                    ("192.0.2.10", 4000),
                )
                self.assertEqual(authed.status, 200)
        wrong = base64.b64encode(b"u:nope").decode()
        denied = await self.serve(
            proxy,
            raw.replace("\r\n\r\n", f"\r\nAuthorization: Basic {wrong}\r\n\r\n"),
            ("192.0.2.10", 4000),
        )
        self.assertEqual(denied.status, 401)

    async def test_stats_without_auth_are_loopback_only(self) -> None:
        # Without credentials to ask for, remote peers get a 403, never the
        # pool IPs, rule set or counters.
        proxy = self.make()
        raw = "GET /__us-proxy/stats HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"
        remote = await self.serve(proxy, raw, ("192.0.2.10", 4000))
        self.assertEqual(remote.status, 403)
        self.assertEqual(proxy.stats.policy_rejections, 1)
        local = await self.serve(proxy, raw, ("127.0.0.1", 4000))
        self.assertEqual(local.status, 200)

    async def test_pac_for_remote_peers_needs_credentials_or_public_pac(self) -> None:
        proxy = self.make(auth="u:p", rules=RuleSet.parse("direct corp.test"))
        raw = "GET /proxy.pac HTTP/1.1\r\nHost: 192.168.1.5:8080\r\n\r\n"
        denied = await self.serve(proxy, raw, ("192.168.1.9", 4000))
        self.assertEqual(denied.status, 401)
        self.assertEqual(proxy.stats.auth_failures, 1)

        token = base64.b64encode(b"u:p").decode()
        writer = await self.serve(
            proxy,
            raw.replace("\r\n\r\n", f"\r\nProxy-Authorization: Basic {token}\r\n\r\n"),
            ("192.168.1.9", 4000),
        )
        self.assertEqual(writer.status, 200)
        self.assertIn(b"application/x-ns-proxy-autoconfig", bytes(writer.data))
        self.assertIn(b'"PROXY 192.168.1.5:8080"', writer.body)
        self.assertIn(b'suffix("corp.test")', writer.body)
        # Remote copies carry no rule-origin comments.
        self.assertNotIn(b"// direct", writer.body)
        self.assertNotIn(b"(line ", writer.body)
        local = await self.serve(proxy, raw, ("127.0.0.1", 4000))
        self.assertIn(b"// direct .corp.test (line 1)", local.body)

        no_auth = self.make(rules=RuleSet.parse("direct corp.test"))
        forbidden = await self.serve(no_auth, raw, ("192.168.1.9", 4000))
        self.assertEqual(forbidden.status, 403)
        open_pac = self.make(public_pac=True, rules=RuleSet.parse("direct corp.test"))
        served = await self.serve(open_pac, raw, ("192.168.1.9", 4000))
        self.assertEqual(served.status, 200)
        self.assertIn(b'suffix("corp.test")', served.body)
        self.assertNotIn(b"(line 1)", served.body)

    async def test_pac_rejects_unsafe_host_header(self) -> None:
        proxy = self.make()
        for raw in (
            'GET /wpad.dat HTTP/1.1\r\nHost: evil";alert(1)//:8080\r\n\r\n',
            "GET /wpad.dat HTTP/1.1\r\n\r\n",
        ):
            with self.subTest(raw=raw):
                writer = await self.serve(proxy, raw, ("127.0.0.1", 4000))
                self.assertIn(b'"PROXY 127.0.0.1:8080"', writer.body)
                self.assertNotIn(b"evil", writer.body)

    async def test_rules_route_and_misc_endpoints(self) -> None:
        proxy = self.make(rules=RuleSet.parse("block ads.test"))
        peer = ("127.0.0.1", 4000)
        rules = await self.serve(proxy, "GET /__us-proxy/rules HTTP/1.1\r\n\r\n", peer)
        self.assertEqual(json.loads(rules.body)["rules"][0]["pattern"], ".ads.test")
        route = await self.serve(
            proxy, "GET /__us-proxy/route?host=x.ads.test:8443 HTTP/1.1\r\n\r\n", peer
        )
        self.assertEqual(json.loads(route.body)["action"], "block")
        self.assertEqual(json.loads(route.body)["port"], 8443)
        route6 = await self.serve(
            proxy, "GET /__us-proxy/route?host=::1&port=22 HTTP/1.1\r\n\r\n", peer
        )
        self.assertEqual(json.loads(route6.body)["host"], "::1")
        self.assertEqual(json.loads(route6.body)["action"], "direct")
        missing = await self.serve(proxy, "GET /__us-proxy/route HTTP/1.1\r\n\r\n", peer)
        self.assertEqual(missing.status, 400)
        badport = await self.serve(
            proxy, "GET /__us-proxy/route?host=a&port=x HTTP/1.1\r\n\r\n", peer
        )
        self.assertEqual(badport.status, 400)
        unknown = await self.serve(proxy, "GET /__us-proxy/nope HTTP/1.1\r\n\r\n", peer)
        self.assertEqual(unknown.status, 404)
        post = await self.serve(proxy, "POST /__us-proxy/stats HTTP/1.1\r\n\r\n", peer)
        self.assertEqual(post.status, 405)
        head = await self.serve(proxy, "HEAD /proxy.pac HTTP/1.1\r\n\r\n", peer)
        self.assertEqual(head.body, b"")
        self.assertEqual(proxy.stats.requests["local"], 8)

    async def test_non_local_requests_fall_through(self) -> None:
        proxy = self.make()
        writer = FakeWriter()
        for raw in (
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\n\r\n",
            "GET /index.html HTTP/1.1\r\n\r\n",
        ):
            with self.subTest(raw=raw):
                request = server._parse_request(raw.encode())
                self.assertFalse(await proxy._serve_local(request, writer))
        self.assertEqual(bytes(writer.data), b"")


# ---------------------------------------------------------------------------
# server end-to-end over loopback sockets
# ---------------------------------------------------------------------------


class ServerTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name)
        self._servers: List[USProxyServer] = []

    async def asyncTearDown(self) -> None:
        for proxy in self._servers:
            await proxy.close()
        self._tmp.cleanup()

    async def start(self, **kwargs: Any) -> USProxyServer:
        kwargs.setdefault("mode", "direct")
        proxy = USProxyServer(host="127.0.0.1", port=0, state_dir=self.state_dir, **kwargs)
        await proxy.start()
        self._servers.append(proxy)
        return proxy

    async def open(self, proxy: USProxyServer, socks: bool = False):
        address = proxy.socks_address if socks else proxy.bound_address
        return await asyncio.wait_for(asyncio.open_connection(*address), IO_TIMEOUT)

    async def socks_connect(
        self,
        proxy: USProxyServer,
        host: str,
        port: int,
        auth: Optional[Tuple[str, str]] = None,
        methods: bytes = b"\x00",
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter, int]:
        reader, writer = await self.open(proxy)
        writer.write(b"\x05" + bytes([len(methods)]) + methods)
        await writer.drain()
        choice = await asyncio.wait_for(reader.readexactly(2), IO_TIMEOUT)
        self.assertEqual(choice[0], 5)
        if choice[1] == 0xFF:
            return reader, writer, -1
        if choice[1] == 2:
            user, password = auth or ("", "")
            writer.write(
                b"\x01" + bytes([len(user)]) + user.encode()
                + bytes([len(password)]) + password.encode()
            )
            await writer.drain()
            status = await asyncio.wait_for(reader.readexactly(2), IO_TIMEOUT)
            if status[1] != 0:
                return reader, writer, -2
        writer.write(b"\x05\x01\x00" + _socks_target(host, port))
        await writer.drain()
        head = await asyncio.wait_for(reader.readexactly(4), IO_TIMEOUT)
        tail = {1: 4, 4: 16}[head[3]]
        await asyncio.wait_for(reader.readexactly(tail + 2), IO_TIMEOUT)
        return reader, writer, head[1]

    async def echo_roundtrip(self, reader, writer, payload: bytes = b"ping") -> bytes:
        writer.write(payload)
        await writer.drain()
        data = await asyncio.wait_for(reader.readexactly(len(payload)), IO_TIMEOUT)
        writer.close()
        return data


class SocksServerTests(ServerTestCase):
    async def test_noauth_ipv4_connect(self) -> None:
        proxy = await self.start()
        async with Origin() as origin:
            reader, writer, code = await self.socks_connect(proxy, "127.0.0.1", origin.port)
            self.assertEqual(code, 0)
            self.assertEqual(await self.echo_roundtrip(reader, writer), b"ping")
        await asyncio.sleep(0.05)
        snap = proxy.stats.snapshot()
        self.assertEqual(snap["requests"]["socks"], 1)
        self.assertEqual(snap["routes"]["direct"], 1)
        self.assertGreaterEqual(snap["bytes"]["up"], 4)
        self.assertGreaterEqual(snap["bytes"]["down"], 4)
        self.assertEqual(snap["upstreams"]["direct"]["success"], 1)

    async def test_domain_connect(self) -> None:
        proxy = await self.start()
        async with Origin() as origin:
            reader, writer, code = await self.socks_connect(proxy, "localhost", origin.port)
            self.assertEqual(code, 0)
            self.assertEqual(await self.echo_roundtrip(reader, writer, b"dom"), b"dom")

    @unittest.skipUnless(HAS_IPV6, "IPv6 loopback unavailable")
    async def test_ipv6_connect(self) -> None:
        proxy = await self.start()
        async with Origin(host="::1") as origin:
            reader, writer, code = await self.socks_connect(proxy, "::1", origin.port)
            self.assertEqual(code, 0)
            self.assertEqual(await self.echo_roundtrip(reader, writer, b"six"), b"six")

    async def test_userpass_auth(self) -> None:
        proxy = await self.start(auth="alice:s3cret")
        async with Origin() as origin:
            reader, writer, code = await self.socks_connect(
                proxy, "127.0.0.1", origin.port, auth=("alice", "s3cret"), methods=b"\x00\x02"
            )
            self.assertEqual(code, 0)
            self.assertEqual(await self.echo_roundtrip(reader, writer), b"ping")

            _, writer, code = await self.socks_connect(
                proxy, "127.0.0.1", origin.port, auth=("alice", "wrong"), methods=b"\x02"
            )
            writer.close()
            self.assertEqual(code, -2)

            _, writer, code = await self.socks_connect(proxy, "127.0.0.1", origin.port)
            writer.close()
            self.assertEqual(code, -1)  # no-auth refused when auth is on
        self.assertEqual(proxy.stats.auth_failures, 2)

    async def test_userpass_accepted_when_auth_off(self) -> None:
        proxy = await self.start()
        async with Origin() as origin:
            reader, writer, code = await self.socks_connect(
                proxy, "127.0.0.1", origin.port, auth=("any", "thing"), methods=b"\x02"
            )
            self.assertEqual(code, 0)
            writer.close()

    async def test_block_and_self_loop(self) -> None:
        proxy = await self.start(rules=RuleSet.parse("block blocked.test"))
        _, writer, code = await self.socks_connect(proxy, "www.blocked.test", 443)
        writer.close()
        self.assertEqual(code, 2)
        _, writer, code = await self.socks_connect(proxy, "127.0.0.1", proxy.bound_address[1])
        writer.close()
        self.assertEqual(code, 2)
        self.assertEqual(proxy.stats.routes["block"], 1)

    async def test_unsupported_command_and_refused(self) -> None:
        proxy = await self.start()
        reader, writer = await self.open(proxy)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        await asyncio.wait_for(reader.readexactly(2), IO_TIMEOUT)
        writer.write(b"\x05\x02\x00" + _socks_target("127.0.0.1", 80))  # BIND
        await writer.drain()
        reply = await asyncio.wait_for(reader.readexactly(10), IO_TIMEOUT)
        writer.close()
        self.assertEqual(reply[1], 7)

        _, writer, code = await self.socks_connect(proxy, "127.0.0.1", _free_port())
        writer.close()
        self.assertEqual(code, 5)
        self.assertEqual(proxy.stats.errors, 1)

    async def test_separate_socks_listener(self) -> None:
        proxy = await self.start(socks_port=0)
        self.assertIsNotNone(proxy._socks_server)
        self.assertNotEqual(proxy.socks_address, proxy.bound_address)
        async with Origin() as origin:
            reader, writer = await self.open(proxy, socks=True)
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            self.assertEqual(await reader.readexactly(2), b"\x05\x00")
            writer.write(b"\x05\x01\x00" + _socks_target("127.0.0.1", origin.port))
            await writer.drain()
            reply = await asyncio.wait_for(reader.readexactly(10), IO_TIMEOUT)
            self.assertEqual(reply[1], 0)
            self.assertEqual(await self.echo_roundtrip(reader, writer), b"ping")
        state = server.read_state(proxy.state_file)
        self.assertEqual(state["socks_port"], proxy.socks_address[1])
        self.assertEqual(proxy.stats_snapshot()["socks_port"], proxy.socks_address[1])


class HttpServerTests(ServerTestCase):
    async def http(self, proxy: USProxyServer, raw: str):
        reader, writer = await self.open(proxy)
        writer.write(raw.encode("latin-1"))
        await writer.drain()
        try:
            return await _read_response(reader)
        finally:
            writer.close()

    async def test_basic_auth_challenge_and_success(self) -> None:
        proxy = await self.start(auth="u:p")
        async with Origin("http") as origin:
            url = f"http://127.0.0.1:{origin.port}/hello"
            status, headers, _ = await self.http(proxy, f"GET {url} HTTP/1.1\r\nHost: x\r\n\r\n")
            self.assertEqual(status, 407)
            self.assertEqual(headers["proxy-authenticate"], 'Basic realm="us-proxy"')

            bad = base64.b64encode(b"u:x").decode()
            status, _, _ = await self.http(
                proxy, f"GET {url} HTTP/1.1\r\nProxy-Authorization: Basic {bad}\r\n\r\n"
            )
            self.assertEqual(status, 407)
            status, _, _ = await self.http(
                proxy, f"GET {url} HTTP/1.1\r\nProxy-Authorization: Basic !!!\r\n\r\n"
            )
            self.assertEqual(status, 407)

            good = base64.b64encode(b"u:p").decode()
            status, _, body = await self.http(
                proxy, f"GET {url} HTTP/1.1\r\nProxy-Authorization: Basic {good}\r\n\r\n"
            )
            self.assertEqual((status, body), (200, b"hello"))
            forwarded = origin.requests[-1].decode("latin-1")
            self.assertTrue(forwarded.startswith("GET /hello HTTP/1.1\r\n"))
            self.assertNotIn("Proxy-Authorization", forwarded)
            self.assertIn("Connection: close", forwarded)
        self.assertEqual(proxy.stats.auth_failures, 3)

    async def test_connect_with_auth(self) -> None:
        proxy = await self.start(auth="u:p")
        good = base64.b64encode(b"u:p").decode()
        async with Origin() as origin:
            reader, writer = await self.open(proxy)
            writer.write(
                f"CONNECT 127.0.0.1:{origin.port} HTTP/1.1\r\n"
                f"Proxy-Authorization: Basic {good}\r\n\r\n".encode()
            )
            await writer.drain()
            line = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), IO_TIMEOUT)
            self.assertTrue(line.startswith(b"HTTP/1.1 200"))
            self.assertEqual(await self.echo_roundtrip(reader, writer), b"ping")

    async def test_local_pac_and_stats_endpoints(self) -> None:
        proxy = await self.start(auth="u:p")
        host, port = proxy.bound_address
        status, headers, body = await self.http(
            proxy, f"GET /proxy.pac HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], server.PAC_CONTENT_TYPE)
        self.assertIn(f'"PROXY {host}:{port}"'.encode(), body)
        # Loopback peers read stats without credentials even with auth on.
        status, _, body = await self.http(
            proxy, f"GET http://{host}:{port}/__us-proxy/stats HTTP/1.1\r\n\r\n"
        )
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["listen"], {"host": host, "port": port})
        self.assertTrue(data["auth"])
        self.assertEqual(data["mode"], "direct")

    async def test_fetch_stats_against_running_proxy(self) -> None:
        proxy = await self.start()
        host, port = proxy.bound_address
        data = await asyncio.to_thread(server.fetch_stats, host, port, 3.0)
        self.assertIn("connections", data)
        self.assertEqual(data["requests"]["local"], 1)
        with self.assertRaises((urllib.error.URLError, OSError)):
            await asyncio.to_thread(server.fetch_stats, "127.0.0.1", _free_port(), 1.0)

    async def test_split_tunnel_direct_and_block(self) -> None:
        rules = RuleSet.parse(
            "direct =localhost 127.0.0.0/8\nblock *.ads.test\ndefault block", builtin=False
        )
        # Pool mode with an empty pool: only ``direct`` destinations can work.
        empty_pool = ProxyPool(sources=[], min_refresh_interval=3600)
        proxy = await self.start(mode="pool", pool=empty_pool, rules=rules)
        async with Origin("http") as origin:
            status, _, body = await self.http(
                proxy, f"GET http://127.0.0.1:{origin.port}/ HTTP/1.1\r\n\r\n"
            )
            self.assertEqual((status, body), (200, b"hello"))
        status, _, body = await self.http(
            proxy, "CONNECT x.ads.test:443 HTTP/1.1\r\nHost: x.ads.test:443\r\n\r\n"
        )
        self.assertEqual(status, 403)
        self.assertIn(b"*.ads.test", body)
        status, _, _ = await self.http(
            proxy, "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n"
        )
        self.assertEqual(status, 403)
        self.assertEqual(proxy.stats.routes, {"proxy": 0, "direct": 1, "block": 2})

    async def test_self_loop_protection(self) -> None:
        proxy = await self.start()
        port = proxy.bound_address[1]
        for target in (f"127.0.0.1:{port}", f"localhost:{port}", f"0.0.0.0:{port}"):
            with self.subTest(target=target):
                status, _, _ = await self.http(proxy, f"CONNECT {target} HTTP/1.1\r\n\r\n")
                self.assertEqual(status, 508)
        status, _, _ = await self.http(
            proxy, f"GET http://0.0.0.0:{port}/x HTTP/1.1\r\nHost: 0.0.0.0:{port}\r\n\r\n"
        )
        self.assertEqual(status, 404)  # served locally, not forwarded to itself

    async def test_pool_upstream_failover_and_tracking(self) -> None:
        dead_port = _free_port()
        async with FakeUpstreamProxy() as upstream:
            up_port = upstream.port
            pool = ProxyPool(sources=[], max_failures=2)
            pool._proxies = [
                Proxy("127.0.0.1", dead_port, latency=0.01),
                Proxy("127.0.0.1", up_port, latency=0.5),
            ]
            rules = RuleSet(builtin=False)  # route 127.0.0.1 through the pool
            proxy = await self.start(mode="pool", pool=pool, rules=rules)
            reader, writer = await self.open(proxy)
            writer.write(b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n")
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), IO_TIMEOUT)
            self.assertTrue(head.startswith(b"HTTP/1.1 200"))
            writer.write(b"hi")
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(5), IO_TIMEOUT), b"up:hi")
            writer.close()
            self.assertIn(b"CONNECT origin.test:443", upstream.requests[0])
        snap = proxy.stats.snapshot()
        self.assertEqual(snap["failovers"], 1)
        self.assertEqual(snap["upstreams"][f"proxy 127.0.0.1:{dead_port}"]["failure"], 1)
        self.assertEqual(snap["upstreams"][f"proxy 127.0.0.1:{up_port}"]["success"], 1)
        dead = pool._find(("127.0.0.1", dead_port))
        self.assertEqual(dead.failures, 1)
        self.assertTrue(dead.in_backoff())
        good = pool._find(("127.0.0.1", up_port))
        self.assertEqual(good.successes, 1)
        # The failed proxy now sorts behind the healthy one.
        self.assertEqual(pool.candidates(2)[0].port, up_port)
        stats = proxy.stats_snapshot()
        self.assertEqual(stats["pool"]["size"], 2)
        self.assertEqual(len(stats["pool"]["proxies"]), 2)

    async def test_bad_requests(self) -> None:
        proxy = await self.start()
        status, _, _ = await self.http(proxy, "NONSENSE\r\n\r\n")
        self.assertEqual(status, 400)
        status, _, _ = await self.http(proxy, "GET https://x.test/ HTTP/1.1\r\n\r\n")
        self.assertEqual(status, 400)
        status, _, _ = await self.http(proxy, "CONNECT :443 HTTP/1.1\r\n\r\n")
        self.assertEqual(status, 400)
        status, _, _ = await self.http(proxy, "GET / HTTP/1.1\r\nHost: :80\r\n\r\n")
        self.assertEqual(status, 400)  # empty Host is rejected, never forwarded
        status, _, body = await self.http(proxy, "GET http://:80/ HTTP/1.1\r\n\r\n")
        self.assertEqual(status, 400)

    async def test_state_file_lifecycle(self) -> None:
        proxy = await self.start(auth="u:p", rules=RuleSet(source="/tmp/r.txt"))
        state = server.read_state(proxy.state_file)
        self.assertEqual(state["port"], proxy.bound_address[1])
        self.assertTrue(state["auth"])
        self.assertEqual(state["rules"], "/tmp/r.txt")
        await proxy.close()
        self.assertFalse(proxy.state_file.exists())


# ---------------------------------------------------------------------------
# pool backoff and cache
# ---------------------------------------------------------------------------


class PoolBackoffTests(unittest.TestCase):
    def make_pool(self, **kwargs: Any) -> ProxyPool:
        pool = ProxyPool(sources=[], **kwargs)
        pool._proxies = [
            Proxy("10.0.0.1", 80, latency=0.1),
            Proxy("10.0.0.2", 80, latency=0.2),
            Proxy("10.0.0.3", 80, latency=0.3),
        ]
        return pool

    def test_exponential_backoff_and_eviction(self) -> None:
        pool = self.make_pool(max_failures=4)
        pool.backoff_base, pool.backoff_max = 1.0, 3.0
        with mock.patch.object(pool_mod.time, "monotonic", return_value=100.0):
            delays = []
            for _ in range(3):
                pool.mark_failed("10.0.0.1:80")
                delays.append(pool._find(("10.0.0.1", 80)).backoff_until - 100.0)
            self.assertEqual(delays, [1.0, 2.0, 3.0])  # doubled, then capped
            proxy = pool._find(("10.0.0.1", 80))
            self.assertTrue(proxy.in_backoff())
            self.assertTrue(proxy.in_backoff(now=102.9))
            self.assertFalse(proxy.in_backoff(now=103.0))
            self.assertEqual([p.host for p in pool.candidates(3)][-1], "10.0.0.1")
            health = {row["host"]: row for row in pool.health()}
            self.assertEqual(health["10.0.0.1"]["backoff"], 3.0)
            self.assertEqual(health["10.0.0.1"]["failures"], 3)
            self.assertEqual(health["10.0.0.2"]["backoff"], 0.0)
            pool.mark_failed(Proxy("10.0.0.1", 80))
        self.assertIsNone(pool._find(("10.0.0.1", 80)))
        self.assertEqual(pool.size(), 2)
        self.assertTrue(pool.penalized("10.0.0.1:80"))

    def test_penalty_doubles_per_eviction(self) -> None:
        pool = self.make_pool(max_failures=1)
        with mock.patch.object(pool_mod.time, "time", return_value=1000.0):
            pool.mark_failed(("10.0.0.1", 80))
            self.assertEqual(pool._penalties[("10.0.0.1", 80)], (1000.0 + pool.penalty_base, 1))
            pool._proxies.append(Proxy("10.0.0.1", 80))
            pool._dead.clear()
            pool.mark_failed(("10.0.0.1", 80))
            self.assertEqual(pool._penalties[("10.0.0.1", 80)], (1000.0 + 2 * pool.penalty_base, 2))

    def test_mark_success_resets(self) -> None:
        pool = self.make_pool(max_failures=3)
        pool.mark_failed(("10.0.0.2", 80))
        pool._penalties[("10.0.0.2", 80)] = (time.time() + 60, 1)
        pool.mark_success(("10.0.0.2", 80))
        proxy = pool._find(("10.0.0.2", 80))
        self.assertEqual((proxy.failures, proxy.backoff_until, proxy.successes), (0, 0.0, 1))
        self.assertFalse(proxy.in_backoff())
        self.assertFalse(pool.penalized(proxy))

    def test_stale_reports_are_ignored(self) -> None:
        pool = self.make_pool()
        pool.mark_failed(("192.0.2.1", 9))
        pool.mark_success("192.0.2.1:9")
        pool.mark_failed("garbage")
        pool.mark_failed(("x", "notaport"))
        self.assertEqual(pool.size(), 3)


class PoolCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "sub" / "pool-cache-us.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_cache_file_name(self) -> None:
        self.assertEqual(pool_mod.cache_file("/x", "germany").name, "pool-cache-de.json")
        self.assertEqual(pool_mod.cache_file("/x").name, "pool-cache-us.json")

    def test_save_and_load_roundtrip(self) -> None:
        pool = ProxyPool(sources=[], max_failures=1)
        self.assertFalse(pool.save_cache())  # nothing attached
        self.assertEqual(pool.load_cache(), 0)
        self.assertEqual(pool.attach_cache(self.path), 0)  # file does not exist yet
        pool._proxies = [Proxy("11.0.0.1", 80, latency=0.2, successes=3), Proxy("11.0.0.2", 81)]
        pool.mark_failed(("11.0.0.2", 81))  # evicted -> penalty
        self.assertTrue(pool.save_cache())
        data = pool_mod.read_cache(self.path)
        self.assertEqual(data["country"], "US")
        self.assertEqual([row["host"] for row in data["proxies"]], ["11.0.0.1"])
        self.assertIn("11.0.0.2:81", data["penalties"])
        self.assertFalse(self.path.with_name(self.path.name + ".tmp").exists())

        fresh = ProxyPool(sources=[], cache_path=self.path)
        self.assertEqual(fresh.size(), 1)
        loaded = fresh.list_proxies()[0]
        self.assertEqual((loaded.host, loaded.port, loaded.latency, loaded.successes, loaded.source),
                         ("11.0.0.1", 80, 0.2, 3, "cache"))
        self.assertTrue(fresh.penalized("11.0.0.2:81"))

    def test_load_skips_penalized_and_respects_existing_pool(self) -> None:
        payload = {
            "version": pool_mod.CACHE_VERSION,
            "country": "US",
            "saved_at": time.time(),
            "proxies": [{"host": "11.0.0.1", "port": 80}, {"host": "11.0.0.2", "port": 80},
                        "junk", {"host": "", "port": 1}],
            "penalties": {"11.0.0.2:80": {"until": time.time() + 600, "strikes": 2},
                          "11.0.0.3:80": {"until": time.time() - 1, "strikes": 1},
                          "11.0.0.4:80": {"until": "soon"}},
        }
        self.path.parent.mkdir(parents=True)
        self.path.write_text(json.dumps(payload), encoding="utf-8")
        pool = ProxyPool(sources=[])
        self.assertEqual(pool.attach_cache(self.path), 1)
        self.assertEqual(pool.list_proxies()[0].host, "11.0.0.1")
        self.assertEqual(set(pool._penalties), {("11.0.0.2", 80)})

        busy = ProxyPool(sources=[])
        busy._proxies = [Proxy("11.9.9.9", 80)]
        self.assertEqual(busy.attach_cache(self.path), 0)
        self.assertEqual(busy.size(), 1)
        self.assertEqual(ProxyPool(sources=[]).attach_cache(self.path, load=False), 0)

    def test_load_rejects_stale_wrong_country_and_bad_version(self) -> None:
        self.path.parent.mkdir(parents=True)
        base = {"version": pool_mod.CACHE_VERSION, "country": "US", "saved_at": time.time(),
                "proxies": [{"host": "11.0.0.1", "port": 80}]}
        variants = [
            {**base, "saved_at": time.time() - pool_mod.CACHE_MAX_AGE - 10},
            {**base, "country": "DE"},
            {**base, "version": 999},
        ]
        for payload in variants:
            with self.subTest(payload=payload):
                self.path.write_text(json.dumps(payload), encoding="utf-8")
                self.assertEqual(ProxyPool(sources=[]).attach_cache(self.path), 0)
        self.path.write_text("{not json", encoding="utf-8")
        self.assertEqual(ProxyPool(sources=[]).attach_cache(self.path), 0)
        self.assertEqual(pool_mod.read_cache(self.path), {})

    def test_server_attaches_and_saves_cache(self) -> None:
        async def scenario() -> Path:
            pool = ProxyPool(sources=[])
            pool._proxies = [Proxy("11.0.0.1", 80, successes=1)]
            proxy = USProxyServer(host="127.0.0.1", port=0, mode="pool", pool=pool,
                                  state_dir=self._tmp.name)
            await proxy.start()
            self.assertEqual(pool.cache_path, pool_mod.cache_file(self._tmp.name, "US"))
            await proxy.close()
            return pool.cache_path

        path = asyncio.run(scenario())
        self.assertEqual(pool_mod.read_cache(path)["proxies"][0]["host"], "11.0.0.1")


# ---------------------------------------------------------------------------
# geo
# ---------------------------------------------------------------------------


class _TraceResponse(io.BytesIO):
    def __enter__(self) -> "_TraceResponse":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class _TraceOpener:
    def __init__(self, payload: bytes = b"", error: Optional[BaseException] = None) -> None:
        self.payload = payload
        self.error = error
        self.urls: List[str] = []

    def open(self, request: Any, timeout: float) -> _TraceResponse:
        self.urls.append(request.full_url)
        if self.error is not None:
            raise self.error
        return _TraceResponse(self.payload)


class GeoTests(unittest.TestCase):
    def setUp(self) -> None:
        geo.clear_cache()
        self.addCleanup(geo.clear_cache)

    def test_parse_asn(self) -> None:
        self.assertEqual(geo.parse_asn("AS13335 Cloudflare, Inc."), ("AS13335", "Cloudflare, Inc."))
        self.assertEqual(geo.parse_asn("  as7922  Comcast "), ("AS7922", "Comcast"))
        self.assertEqual(geo.parse_asn("AS15169"), ("AS15169", ""))
        self.assertEqual(geo.parse_asn("Google LLC"), ("", "Google LLC"))
        self.assertEqual(geo.parse_asn("ASN Foo"), ("", "ASN Foo"))
        self.assertEqual(geo.parse_asn(None), ("", ""))
        self.assertEqual(geo.parse_asn(""), ("", ""))

    def test_lookup_trace(self) -> None:
        opener = _TraceOpener(b"fl=1\nip=203.0.113.7\nts=1\nloc=us\nwarp=off\n")
        info = geo._lookup_trace(None, opener, 2.0)
        self.assertEqual((info.ip, info.country_code, info.source),
                         ("203.0.113.7", "US", "cloudflare-trace"))
        self.assertEqual(opener.urls, [geo.TRACE_URL])
        with self.assertRaises(geo.GeoLookupError):
            geo._lookup_trace("1.2.3.4", opener, 2.0)
        with self.assertRaises(geo.GeoLookupError):
            geo._lookup_trace(None, _TraceOpener(b"ip=1.2.3.4\n"), 2.0)
        with self.assertRaises(geo.GeoLookupError):
            geo._lookup_trace(None, _TraceOpener(error=urllib.error.URLError("down")), 2.0)
        http_error = urllib.error.HTTPError(geo.TRACE_URL, 503, "busy", {}, None)
        with self.assertRaises(geo.GeoLookupError) as ctx:
            geo._lookup_trace(None, _TraceOpener(error=http_error), 2.0)
        self.assertIn("503", str(ctx.exception))

    def patch_providers(self, **answers: Any):
        """Replace the consensus lookups; values are GeoInfo or an exception."""
        names = {"ip_api": "_lookup_ip_api", "ipinfo": "_lookup_ipinfo", "trace": "_lookup_trace"}
        stack = contextlib.ExitStack()
        calls: Dict[str, int] = {}
        for key, attr in names.items():
            answer = answers.get(key, geo.GeoLookupError(f"{key} down"))

            def fake(ip, opener, timeout, _answer=answer, _key=key):
                calls[_key] = calls.get(_key, 0) + 1
                if isinstance(_answer, BaseException):
                    raise _answer
                return _answer

            stack.enter_context(mock.patch.object(geo, attr, fake))
        stack.enter_context(mock.patch.object(geo, "_build_opener", lambda proxy: object()))
        return stack, calls

    def test_consensus_majority_and_merge(self) -> None:
        stack, calls = self.patch_providers(
            ip_api=geo.GeoInfo(ip="203.0.113.7", country="United States", country_code="US",
                               city="Ashburn", region="Virginia", isp="Example ISP",
                               org="Example Org", asn="AS64500 Example Net", source="ip-api.com"),
            ipinfo=geo.GeoInfo(ip="203.0.113.7", country="US", country_code="us",
                               org="AS64500 Example Net", asn="AS64500 Example Net",
                               source="ipinfo.io"),
            trace=geo.GeoInfo(ip="203.0.113.7", country="DE", country_code="DE",
                              source="cloudflare-trace"),
        )
        with stack:
            result = geo.get_geo_consensus()
            again = geo.get_geo_consensus()
        self.assertIs(again, result)  # cached
        self.assertEqual(calls, {"ip_api": 1, "ipinfo": 1, "trace": 1})
        self.assertEqual((result.ip, result.country_code, result.country),
                         ("203.0.113.7", "US", "United States"))
        self.assertEqual((result.votes, result.answered, result.queried), (2, 3, 3))
        self.assertAlmostEqual(result.agreement, 0.667)
        self.assertTrue(result.confident)
        self.assertEqual((result.asn, result.as_org), ("AS64500", "Example Net"))
        self.assertEqual((result.isp, result.org), ("Example ISP", "Example Org"))
        self.assertEqual(result.info.city, "Ashburn")
        self.assertTrue(result.is_country("united states"))
        self.assertEqual(result.sources["cloudflare-trace"]["country_code"], "DE")
        payload = result.to_dict()
        self.assertEqual(payload["agreement"], 0.667)
        json.dumps(payload)

    def test_consensus_tie_goes_to_earlier_source(self) -> None:
        stack, _ = self.patch_providers(
            ip_api=geo.GeoInfo(ip="1.1.1.1", country_code="CA", source="ip-api.com"),
            ipinfo=geo.GeoInfo(ip="1.1.1.1", country_code="US", source="ipinfo.io"),
        )
        with stack:
            result = geo.get_geo_consensus(use_cache=False)
        self.assertEqual(result.country_code, "CA")
        self.assertFalse(result.confident)
        self.assertFalse(result.sources["cloudflare-trace"]["ok"])

    def test_consensus_single_answer_not_confident(self) -> None:
        stack, _ = self.patch_providers(
            trace=geo.GeoInfo(ip="1.1.1.1", country_code="US", source="cloudflare-trace"),
            ipinfo=geo.GeoInfo(ip="1.1.1.1", country_code="", source="ipinfo.io"),
            ip_api=RuntimeError("boom"),
        )
        with stack:
            result = geo.get_geo_consensus(use_cache=False)
        self.assertEqual((result.country_code, result.votes, result.answered), ("US", 1, 1))
        self.assertFalse(result.confident)
        self.assertEqual(result.country, "United States")
        self.assertIn("RuntimeError", result.sources["ip-api.com"]["error"])
        self.assertEqual(result.sources["ipinfo.io"]["error"], "no country in answer")

    def test_consensus_specific_ip_skips_trace(self) -> None:
        stack, calls = self.patch_providers(
            ip_api=geo.GeoInfo(ip="8.8.8.8", country_code="US", source="ip-api.com"),
            ipinfo=geo.GeoInfo(ip="8.8.8.8", country_code="US", source="ipinfo.io"),
        )
        with stack:
            result = geo.get_geo_consensus(ip="8.8.8.8", use_cache=False)
        self.assertNotIn("trace", calls)
        self.assertEqual((result.queried, result.votes), (2, 2))
        self.assertTrue(result.confident)

    def test_consensus_failures(self) -> None:
        stack, _ = self.patch_providers()
        with stack:
            with self.assertRaises(geo.GeoLookupError) as ctx:
                geo.get_geo_consensus(use_cache=False)
        self.assertIn("ip-api.com", str(ctx.exception))
        with self.assertRaises(geo.GeoLookupError):
            geo.get_geo_consensus(ip="1.2.3.4", sources=["cloudflare-trace"])
        with self.assertRaises(geo.GeoLookupError):
            geo.get_geo_consensus(sources=["nope"])


# ---------------------------------------------------------------------------
# route_cmd
# ---------------------------------------------------------------------------


class RouteCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        parser = argparse.ArgumentParser(prog="t")
        route_cmd.register(parser.add_subparsers(dest="command"))
        self.parser = parser
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.rules = Path(self._tmp.name) / "rules.txt"
        self.rules.write_text("block ads.test\ndirect port:22\ndefault proxy\n", encoding="utf-8")

    def run_cmd(self, *argv: str) -> Tuple[int, str, str]:
        args = self.parser.parse_args(list(argv))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = args.func(args)
        return code, out.getvalue(), err.getvalue()

    def test_registered_in_cli(self) -> None:
        from us_proxy import cli, commands

        self.assertIn("route_cmd", commands.extension_modules())
        parser = cli.build_parser()
        for argv, func in (
            (["route", "check", "x.test"], route_cmd._cmd_route_check),
            (["route", "pac"], route_cmd._cmd_route_pac),
            (["proxy-stats"], route_cmd._cmd_proxy_stats),
            (["geo-check", "--country", "US"], route_cmd._cmd_geo_check),
        ):
            with self.subTest(argv=argv):
                parsed = parser.parse_args(argv)
                self.assertIs(parsed.func, func)
        self.assertEqual(parser.parse_args(["geo-check", "--country", "DE"]).expect_country, "DE")

    def test_cli_main_end_to_end(self) -> None:
        from us_proxy import cli

        out = io.StringIO()
        config = Path(self._tmp.name) / "config.toml"
        with contextlib.redirect_stdout(out):
            code = cli.main(["--config", str(config), "route", "check", "--json",
                             "--rules", str(self.rules), "ads.test"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["results"][0]["action"], "block")

    def test_parse_target(self) -> None:
        parse = route_cmd.parse_target
        self.assertEqual(parse("example.com"), ("example.com", 443))
        self.assertEqual(parse("example.com:22"), ("example.com", 22))
        self.assertEqual(parse("[::1]:80"), ("::1", 80))
        self.assertEqual(parse("::1"), ("::1", 443))
        self.assertEqual(parse("10.0.0.1", 80), ("10.0.0.1", 80))
        self.assertEqual(parse("http://Example.com/path"), ("example.com", 80))
        self.assertEqual(parse("https://example.com:8443/"), ("example.com", 8443))
        for bad in ("", "example.com:abc", "example.com:0", "example.com:70000",
                    "http:///nohost", "http://x.test:99999/"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse(bad)

    def test_route_check_text(self) -> None:
        code, out, _ = self.run_cmd("route", "check", "--rules", str(self.rules),
                                    "www.ads.test", "host.test:22", "example.com", "192.168.1.1")
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertIn(str(self.rules), lines[0])
        self.assertRegex(lines[1], r"www\.ads\.test:443\s+block\s+block \.ads\.test \(line 1\)")
        self.assertRegex(lines[2], r"host\.test:22\s+direct\s+direct port:22 \(line 2\)")
        self.assertRegex(lines[3], r"example\.com:443\s+proxy\s+default")
        self.assertRegex(lines[4], r"192\.168\.1\.1:443\s+direct\s+.*built-in")

    def test_route_check_json_and_no_builtin(self) -> None:
        code, out, _ = self.run_cmd("route", "check", "--json", "--no-builtin", "10.0.0.1:80")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertFalse(payload["rules"]["builtin_bypass"])
        self.assertEqual(payload["results"][0]["action"], "proxy")
        self.assertEqual(payload["results"][0]["port"], 80)

    def test_route_check_errors(self) -> None:
        bad = Path(self._tmp.name) / "bad.txt"
        bad.write_text("allow x.test\n", encoding="utf-8")
        code, _, err = self.run_cmd("route", "check", "--rules", str(bad), "x.test")
        self.assertEqual(code, 2)
        self.assertIn("unknown action", err)
        code, _, err = self.run_cmd("route", "check", "x.test:nope")
        self.assertEqual(code, 2)
        self.assertIn("invalid port", err)

    def test_route_pac_stdout_and_file(self) -> None:
        code, out, _ = self.run_cmd("route", "pac", "--rules", str(self.rules),
                                    "--host", "10.0.0.5", "--port", "3128")
        self.assertEqual(code, 0)
        self.assertIn("function FindProxyForURL", out)
        self.assertIn('"PROXY 10.0.0.5:3128"', out)
        self.assertIn('suffix("ads.test")', out)

        target = Path(self._tmp.name) / "out" / "proxy.pac"
        code, out, _ = self.run_cmd("route", "pac", "--output", str(target))
        self.assertEqual(code, 0)
        self.assertIn(str(target), out)
        self.assertIn('"PROXY 127.0.0.1:8080"', target.read_text(encoding="utf-8"))

        code, _, err = self.run_cmd("route", "pac", "--port", "0")
        self.assertEqual(code, 2)

    def sample_stats(self) -> Dict[str, Any]:
        stats = ProxyStats(clock=lambda: 1000.0)
        stats.connection_opened()
        stats.request("connect")
        stats.routed("proxy")
        stats.add_up(2048)
        stats.add_down(3 * 1024 * 1024)
        stats.upstream_ok("tor")
        stats.upstream_failed("proxy 1.2.3.4:80", "timed out")
        payload = stats.snapshot()
        payload.update({
            "mode": "auto", "country": "US", "listen": {"host": "127.0.0.1", "port": 8080},
            "socks_port": 1080, "auth": True,
            "rules": {"source": None, "count": 0, "default": "proxy", "builtin_bypass": True},
            "pool": {"size": 4, "proxies": []}, "tor": {"running": True, "socks_port": 9050},
        })
        return payload

    def test_proxy_stats_text_and_json(self) -> None:
        payload = self.sample_stats()
        with mock.patch.object(server, "fetch_stats", return_value=payload) as fetch:
            code, out, _ = self.run_cmd("proxy-stats", "--port", "9999")
            fetch.assert_called_once_with("127.0.0.1", 9999, timeout=2.0)
        self.assertEqual(code, 0)
        self.assertIn("127.0.0.1:8080  mode auto  country US", out)
        self.assertIn("1 active, 1 total", out)
        self.assertIn("up 2.0 KiB, down 3.0 MiB", out)
        self.assertIn("connect 1", out)
        self.assertIn("SOCKS5 port : 1080", out)
        self.assertIn("Auth        : on", out)
        self.assertIn("Pool        : 4 live proxies", out)
        self.assertIn("Tor         : running (SOCKS 9050)", out)
        self.assertIn("last error: timed out", out)

        with mock.patch.object(server, "fetch_stats", return_value=payload):
            code, out, _ = self.run_cmd("proxy-stats", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["socks_port"], 1080)

    def test_proxy_stats_unreachable(self) -> None:
        with mock.patch.object(server, "fetch_stats", side_effect=urllib.error.URLError("refused")):
            code, out, err = self.run_cmd("proxy-stats")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("cannot read stats from 127.0.0.1:8080", err)

    def test_format_helpers(self) -> None:
        self.assertEqual(route_cmd._human_bytes(512), "512 B")
        self.assertEqual(route_cmd._human_bytes(5 * 1024 ** 4), "5120.0 GiB")
        self.assertEqual(route_cmd._human_bytes("x"), "?")
        self.assertEqual(route_cmd._human_duration(3725), "1h02m05s")
        self.assertEqual(route_cmd._human_duration(65), "1m05s")
        self.assertEqual(route_cmd._human_duration(None), "?")
        self.assertIn("Proxy", route_cmd.format_stats({}))

    def consensus(self, code: str = "US") -> geo.GeoConsensus:
        return geo.GeoConsensus(
            ip="203.0.113.7", country_code=code, country="United States", votes=2, answered=3,
            queried=3, confident=True, asn="AS64500", as_org="Example Net", isp="Example ISP",
            sources={"ip-api.com": {"ok": True, "country_code": code, "ip": "203.0.113.7"},
                     "cloudflare-trace": {"ok": False, "error": "timed out"}},
        )

    def test_geo_check_text(self) -> None:
        with mock.patch.object(geo, "get_geo_consensus", return_value=self.consensus()) as call:
            code, out, _ = self.run_cmd("geo-check", "--country", "united states")
            call.assert_called_once_with(ip=None, proxy=None, timeout=geo.DEFAULT_TIMEOUT,
                                         use_cache=False)
        self.assertEqual(code, 0)
        self.assertIn("IP          : 203.0.113.7", out)
        self.assertIn("Country     : US (United States)", out)
        self.assertIn("ASN         : AS64500 Example Net", out)
        self.assertIn("2/3 answered (67%)", out)
        self.assertIn("Expected    : US -> match", out)
        self.assertIn("cloudflare-trace   error: timed out", out)

    def test_geo_check_json_mismatch_and_ip(self) -> None:
        with mock.patch.object(geo, "get_geo_consensus", return_value=self.consensus("DE")) as call:
            code, out, _ = self.run_cmd("geo-check", "--ip", "8.8.8.8", "--country", "US", "--json")
            self.assertEqual(call.call_args.kwargs["ip"], "8.8.8.8")
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual((payload["expected"], payload["match"]), ("US", False))
        self.assertEqual(payload["agreement"], 0.667)

    def test_geo_check_errors(self) -> None:
        code, _, err = self.run_cmd("geo-check", "--country", "Atlantis")
        self.assertEqual(code, 2)
        self.assertIn("Unknown country", err)
        with mock.patch.object(geo, "get_geo_consensus",
                               side_effect=geo.GeoLookupError("all providers failed")):
            code, _, err = self.run_cmd("geo-check")
        self.assertEqual(code, 1)
        self.assertIn("all providers failed", err)


if __name__ == "__main__":
    unittest.main()
