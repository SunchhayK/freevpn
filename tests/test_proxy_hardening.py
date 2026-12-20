"""Regression tests for the local-proxy security audit (scratchpad/audit/proxy.md).

Each finding has a test that replays the probe from the report: non-canonical
loopback literals (``127.1``, ``0x7f000001``), an empty SOCKS5 domain, bare-LF
header injection, a remote client tunnelling to 127.0.0.1, Transfer-Encoding
conflicts, connection caps, local-endpoint exposure, poisoned pool lists, a
stale Tor pid file and ``us-proxy stop`` pointed at an unrelated process.

Every network peer is an asyncio server on 127.0.0.1 started by the test; a
"remote" client is simulated through the writer's peername.
"""

from __future__ import annotations

import asyncio
import io
import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

from us_proxy import cli, pool as pool_mod, server, tor_backend
from us_proxy.routing import RuleSet
from us_proxy.server import USProxyServer, normalize_destination

IO_TIMEOUT = 5.0
REMOTE_PEER = ("192.0.2.10", 4000)
LOCAL_PEER = ("127.0.0.1", 4000)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


class FakeWriter:
    """``StreamWriter`` stand-in with a configurable peer address."""

    def __init__(self, peer: Optional[Tuple[str, int]] = LOCAL_PEER) -> None:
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


def make_reader(data: bytes = b"") -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    if data:
        reader.feed_data(data)
    reader.feed_eof()
    return reader


class Origin:
    """Echo server, or a tiny HTTP origin that records heads and bodies."""

    def __init__(self, kind: str = "echo") -> None:
        self.kind = kind
        self.server: Optional[asyncio.AbstractServer] = None
        self.requests: List[bytes] = []
        self.bodies: List[bytes] = []

    async def __aenter__(self) -> "Origin":
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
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
                length = 0
                for line in head.decode("latin-1").split("\r\n"):
                    name, _, value = line.partition(":")
                    if name.strip().lower() == "content-length":
                        length = int(value)
                self.bodies.append(await reader.readexactly(length) if length else b"")
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                await writer.drain()
            else:
                while True:
                    chunk = await reader.read(4096)
                    if not chunk:
                        break
                    writer.write(chunk)
                    await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ValueError):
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


def _socks_request(host: str, port: int) -> bytes:
    """SOCKS5 CONNECT request body (after the version byte) with no auth."""
    try:
        address = b"\x01" + socket.inet_pton(socket.AF_INET, host)
    except OSError:
        try:
            address = b"\x04" + socket.inet_pton(socket.AF_INET6, host)
        except OSError:
            name = host.encode()
            address = b"\x03" + bytes([len(name)]) + name
    return b"\x01\x00" + b"\x05\x01\x00" + address + struct.pack(">H", port)


class ServerTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name)
        self._servers: List[USProxyServer] = []

    async def asyncTearDown(self) -> None:
        for proxy in self._servers:
            await proxy.close()
        self._tmp.cleanup()

    def make(self, port: int = 0, **kwargs: Any) -> USProxyServer:
        kwargs.setdefault("mode", "direct")
        return USProxyServer(host="127.0.0.1", port=port, state_dir=self.state_dir, **kwargs)

    async def start(self, **kwargs: Any) -> USProxyServer:
        proxy = self.make(**kwargs)
        await proxy.start()
        self._servers.append(proxy)
        return proxy

    async def open(self, proxy: USProxyServer):
        return await asyncio.wait_for(asyncio.open_connection(*proxy.bound_address), IO_TIMEOUT)

    async def http(self, proxy: USProxyServer, raw: str):
        reader, writer = await self.open(proxy)
        writer.write(raw.encode("latin-1"))
        await writer.drain()
        try:
            return await _read_response(reader)
        finally:
            writer.close()

    async def socks(self, proxy: USProxyServer, request: bytes) -> bytes:
        """Send a raw SOCKS5 request; return the reply after the method choice."""
        reader, writer = await self.open(proxy)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(2), IO_TIMEOUT), b"\x05\x00")
        writer.write(request)
        await writer.drain()
        try:
            return await asyncio.wait_for(reader.read(64), IO_TIMEOUT)
        finally:
            writer.close()


# ---------------------------------------------------------------------------
# finding 3 / 11: canonical destinations
# ---------------------------------------------------------------------------


class NormalizeDestinationTests(unittest.TestCase):
    def test_ipv4_shorthands_become_dotted_quads(self) -> None:
        for raw in ("127.1", "0x7f000001", "2130706433", "0177.0.0.1", "0x7f.1", "0x7f.0.0.1", "127.0.0.1"):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_destination(raw), "127.0.0.1")
        self.assertEqual(normalize_destination("0x0a000001"), "10.0.0.1")
        self.assertEqual(normalize_destination("1.2.3"), "1.2.0.3")

    def test_ipv6_and_mapped_literals(self) -> None:
        self.assertEqual(normalize_destination("[::ffff:127.0.0.1]"), "127.0.0.1")
        self.assertEqual(normalize_destination("::FFFF:10.0.0.1"), "10.0.0.1")
        self.assertEqual(normalize_destination("[2001:DB8::1]"), "2001:db8::1")
        self.assertEqual(normalize_destination("fe80::1%en0"), "fe80::1")

    def test_host_names(self) -> None:
        self.assertEqual(normalize_destination("Example.COM."), "example.com")
        self.assertEqual(normalize_destination("localhost"), "localhost")
        self.assertEqual(normalize_destination("xn--bcher-kva.example"), "xn--bcher-kva.example")
        self.assertEqual(normalize_destination("a-b.c1"), "a-b.c1")

    def test_underscore_labels_are_accepted(self) -> None:
        # Not RFC 1123 host names, but legal DNS labels that browsers, curl and
        # most resolvers accept; main forwarded them and so must we.
        for raw, expected in (
            ("dev_box.corp", "dev_box.corp"),
            ("My_Host", "my_host"),
            ("_dmarc.example.com", "_dmarc.example.com"),
            ("a_b-c.example.", "a_b-c.example"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_destination(raw), expected)
                server._assert_clean_host(expected, 443)
        for raw in ("-bad_.example", "bad_-.example", "_" * 64 + ".com"):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    normalize_destination(raw)

    def test_rejects_empty_and_malformed(self) -> None:
        for raw in (
            "", " ", "[]", "-bad.example", "bad-.example", "a..b", ".example.com",
            "a" * 64 + ".com", "a." * 127 + "com",
            "evil\nhost", "evil\rhost", "host name", "host:443", "1.2.3.4.5",
            "b\xfccher.example", "*.example.com", "ex!ample",
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    normalize_destination(raw)

    def test_ip_helper_unwraps_mapped_loopback(self) -> None:
        address = server._ip("::ffff:127.0.0.1")
        self.assertEqual(str(address), "127.0.0.1")
        self.assertTrue(address.is_loopback)
        self.assertTrue(server._ip("[::ffff:127.0.0.1]").is_loopback)

    def test_is_self_sees_through_shorthands(self) -> None:
        proxy = USProxyServer(host="127.0.0.1", port=8080, mode="direct")
        for raw in ("127.1", "0x7f000001", "2130706433", "[::ffff:127.0.0.1]"):
            with self.subTest(raw=raw):
                self.assertTrue(proxy._is_self(normalize_destination(raw), 8080))

    def test_clean_host_assertions(self) -> None:
        for bad in ("", "example.com\r\nX: y", "[::1]", "host name", "a\x00b"):
            with self.subTest(bad=bad):
                with self.assertRaises(server.Socks5Error):
                    server._encode_socks_destination(bad, 443)
                with self.assertRaises(server.UpstreamError):
                    server._assert_clean_host(bad, 443)
        with self.assertRaises(server.UpstreamError):
            server._assert_clean_host("example.com", 0)
        with self.assertRaises(server.UpstreamError):
            server._assert_clean_host("example.com", 70000)
        self.assertTrue(server._encode_socks_destination("example.com", 443).startswith(b"\x03\x0b"))


class CanonicalLoopGuardTests(ServerTestCase):
    async def test_connect_self_via_shorthand_is_a_loop(self) -> None:
        proxy = await self.start()
        port = proxy.bound_address[1]
        for literal in ("127.1", "0x7f000001", "2130706433", "0177.0.0.1", "[::ffff:127.0.0.1]"):
            with self.subTest(literal=literal):
                status, _, _ = await self.http(proxy, f"CONNECT {literal}:{port} HTTP/1.1\r\n\r\n")
                self.assertEqual(status, 508)
        status, _, body = await self.http(
            proxy, f"GET http://127.1:{port}/__us-proxy/stats HTTP/1.1\r\n\r\n"
        )
        self.assertEqual(status, 200)  # served locally, never forwarded to itself
        self.assertEqual(json.loads(body)["pid"], os.getpid())

    async def test_shorthand_matches_cidr_block_rules(self) -> None:
        proxy = await self.start(rules=RuleSet.parse("block 10.0.0.0/8\ndefault direct", builtin=False))
        for literal in ("0x0a000001", "10.1", "167772161"):
            with self.subTest(literal=literal):
                status, _, body = await self.http(proxy, f"CONNECT {literal}:22 HTTP/1.1\r\n\r\n")
                self.assertEqual(status, 403)
                self.assertIn(b"10.0.0.0/8", body)

    async def test_socks_empty_domain_is_refused(self) -> None:
        proxy = await self.start()
        async with Origin() as origin:
            reply = await self.socks(
                proxy, b"\x05\x01\x00\x03\x00" + struct.pack(">H", origin.port)
            )
        self.assertEqual(reply[:2], b"\x05\x01")  # general failure, nothing connected
        reply = await self.socks(
            proxy, b"\x05\x01\x00\x03\x00" + struct.pack(">H", proxy.bound_address[1])
        )
        self.assertEqual(reply[:2], b"\x05\x01")

    async def test_socks_shorthand_loop_and_bad_name(self) -> None:
        proxy = await self.start()
        port = proxy.bound_address[1]
        name = b"127.1"
        reply = await self.socks(proxy, b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", port))
        self.assertEqual(reply[:2], b"\x05\x02")
        name = b"bad name"  # underscores are legal labels now; whitespace is not
        reply = await self.socks(proxy, b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", 80))
        self.assertEqual(reply[:2], b"\x05\x01")
        reply = await self.socks(proxy, b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack(">H", 0))
        self.assertEqual(reply[:2], b"\x05\x01")


# ---------------------------------------------------------------------------
# finding 2: header injection
# ---------------------------------------------------------------------------


class HeaderInjectionTests(ServerTestCase):
    def test_parse_request_rejects_control_characters(self) -> None:
        parse = server._parse_request
        for raw in (
            b"GET / HTTP/1.1\r\nX-A: a\nX-Injected: yes\r\n\r\n",
            b"GET / HTTP/1.1\r\nX-A: a\rX-Injected: yes\r\n\r\n",
            b"GET / HTTP/1.1\r\nX-A: a\x00b\r\n\r\n",
            b"GET / HTTP/1.1\r\nX A: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nX-A\nX-B: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nnocolon\r\n\r\n",
            b"GET / FTP/1.1\r\n\r\n",
            b"GET /\nX: y HTTP/1.1\r\n\r\n",
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    parse(raw)
        request = parse(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Tok_en.1: a b\r\n\r\n")
        self.assertEqual(request.headers.get("x-tok_en.1"), "a b")

    async def test_bare_lf_header_never_reaches_the_origin(self) -> None:
        proxy = await self.start()
        async with Origin("http") as origin:
            target = f"127.0.0.1:{origin.port}"
            status, _, _ = await self.http(
                proxy,
                f"GET http://{target}/lf HTTP/1.1\r\nHost: {target}\r\n"
                "Proxy-Authorization: Basic c3RyaXA=\r\n"
                "X-A: a\nX-Injected: yes\nProxy-Authorization: Basic c211Z2dsZWQ=\r\n\r\n",
            )
            self.assertEqual(status, 400)
            status, _, _ = await self.http(
                proxy, f"GET /hostlf HTTP/1.1\r\nHost: {target}\nX-Inj: 1\r\n\r\n"
            )
            self.assertEqual(status, 400)
            await asyncio.sleep(0.05)
            self.assertEqual(origin.requests, [])

    async def test_connect_target_validation(self) -> None:
        proxy = await self.start()
        for target in ("example.com:0", "example.com:70000", "bad!host:443", "exa mple.com:443", "1.2.3.4.5:80"):
            with self.subTest(target=target):
                status, _, _ = await self.http(proxy, f"CONNECT {target} HTTP/1.1\r\n\r\n")
                self.assertEqual(status, 400)
        status, _, _ = await self.http(proxy, "GET http://bad!host/ HTTP/1.1\r\n\r\n")
        self.assertEqual(status, 400)
        status, _, _ = await self.http(proxy, "GET http://example.com:99999/ HTTP/1.1\r\n\r\n")
        self.assertEqual(status, 400)
        status, _, _ = await self.http(proxy, "GET / HTTP/1.1\r\nHost: example.com:0\r\n\r\n")
        self.assertEqual(status, 400)

    async def test_http_tunnel_refuses_a_dirty_host(self) -> None:
        proxy = self.make()
        writer = FakeWriter()
        reader = make_reader(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        with mock.patch.object(
            server.asyncio, "open_connection", new=mock.AsyncMock(return_value=(reader, writer))
        ):
            with self.assertRaises(server.UpstreamError):
                await proxy._http_tunnel("10.0.0.1", 3128, "example.com\nX-Smuggled: 1", 80)
        self.assertEqual(bytes(writer.data), b"")
        self.assertTrue(writer.closed)


# ---------------------------------------------------------------------------
# finding 1: remote clients cannot pivot into the host or its networks
# ---------------------------------------------------------------------------


class DestinationPolicyTests(ServerTestCase):
    FORBIDDEN = (
        "127.0.0.1", "127.1", "0x7f000001", "::1", "[::ffff:127.0.0.1]", "0.0.0.0", "::",
        "169.254.169.254", "fe80::1", "224.0.0.1", "ff02::1", "255.255.255.255", "240.0.0.1",
        "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "fc00::1",
        # 6to4 and Teredo with loopback / unspecified embedded, "this network"
        "2002:7f00:1::", "2001:0:7f00:1::", "2001::1", "0.1.2.3", "2001:db8::1",
    )

    async def test_remote_connect_to_internal_literals_is_forbidden(self) -> None:
        proxy = await self.start()
        async with Origin() as origin:
            for literal in self.FORBIDDEN:
                with self.subTest(literal=literal):
                    writer = FakeWriter(REMOTE_PEER)
                    authority = server._format_host_port(literal, origin.port)
                    request = server._parse_request(f"CONNECT {authority} HTTP/1.1\r\n\r\n".encode())
                    host, port = server._split_host_port(request.target, 443)
                    await proxy._handle_connect(request, host, port, make_reader(), writer)
                    self.assertEqual(writer.status, 403, literal)
                    self.assertIn(b"not allowed for remote clients", writer.body)
            self.assertEqual(proxy.stats.policy_rejections, len(self.FORBIDDEN))
            # The very same request from a loopback client still works.
            writer = FakeWriter(LOCAL_PEER)
            request = server._parse_request(f"CONNECT 127.0.0.1:{origin.port} HTTP/1.1\r\n\r\n".encode())
            await proxy._handle_connect(request, "127.0.0.1", origin.port, make_reader(), writer)
            self.assertTrue(bytes(writer.data).startswith(b"HTTP/1.1 200 Connection Established"))

    async def test_remote_http_forward_and_socks_are_forbidden_too(self) -> None:
        proxy = await self.start()
        async with Origin("http") as origin:
            writer = FakeWriter(REMOTE_PEER)
            request = server._parse_request(
                f"GET http://127.0.0.1:{origin.port}/pivot HTTP/1.1\r\nHost: 127.0.0.1:{origin.port}\r\n\r\n".encode()
            )
            await proxy._handle_http(request, make_reader(), writer)
            self.assertEqual(writer.status, 403)

            writer = FakeWriter(REMOTE_PEER)
            await proxy._handle_socks(make_reader(_socks_request("127.0.0.1", origin.port)), writer)
            self.assertEqual(bytes(writer.data)[:2], b"\x05\x00")  # method choice
            self.assertEqual(bytes(writer.data)[2:4], b"\x05\x02")  # not allowed by ruleset
            writer = FakeWriter(REMOTE_PEER)
            await proxy._handle_socks(make_reader(_socks_request("169.254.169.254", 80)), writer)
            self.assertEqual(bytes(writer.data)[2:4], b"\x05\x02")
            await asyncio.sleep(0.05)
            self.assertEqual(origin.requests, [])
            self.assertEqual(proxy.stats.policy_rejections, 3)

            # Loopback SOCKS client: unchanged.
            writer = FakeWriter(LOCAL_PEER)
            await proxy._handle_socks(make_reader(_socks_request("127.0.0.1", origin.port)), writer)
            self.assertEqual(bytes(writer.data)[2:4], b"\x05\x00")

    def test_policy_reasons_and_lan_opt_in(self) -> None:
        strict = self.make()
        lan = self.make(allow_lan_destinations=True)
        strict._own_addresses = lan._own_addresses = {ipaddress.ip_address("203.0.113.5")}
        remote = FakeWriter(REMOTE_PEER)
        local = FakeWriter(LOCAL_PEER)
        expectations = {
            "127.0.0.1": "loopback",
            "0.0.0.0": "unspecified",
            "169.254.169.254": "link-local",
            "fe80::1": "link-local",
            "224.0.0.1": "multicast",
            "240.0.0.1": "reserved",
            "10.0.0.1": "private network",
            "100.64.0.1": "private network",
            "fc00::1": "private network",
            "203.0.113.5": "the proxy host",
        }
        for host, reason in expectations.items():
            with self.subTest(host=host):
                self.assertEqual(strict._destination_policy(host, remote), reason)
                self.assertIsNone(strict._destination_policy(host, local))
        for host in ("10.0.0.1", "100.64.0.1", "fc00::1", "203.0.113.5"):
            self.assertIsNone(lan._destination_policy(host, remote), host)
        for host in ("127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1"):
            self.assertIsNotNone(lan._destination_policy(host, remote), host)
        self.assertIsNone(strict._destination_policy("8.8.8.8", remote))

    def test_transition_addresses_and_this_network(self) -> None:
        strict = self.make()
        lan = self.make(allow_lan_destinations=True)
        remote = FakeWriter(REMOTE_PEER)
        local = FakeWriter(LOCAL_PEER)
        expectations = {
            "2002:7f00:1::": "loopback (embedded IPv4 127.0.0.1)",  # 6to4
            "2001:0:7f00:1::": "loopback (embedded IPv4 127.0.0.1)",  # Teredo server
            "2001::1": "unspecified (embedded IPv4 0.0.0.0)",
            "0.1.2.3": "unspecified",
            "0.0.0.0": "unspecified",
            "2001:db8::1": "reserved",
            "100::1": "reserved",
            "203.0.113.5": "reserved",  # TEST-NET-3, not globally routable
        }
        for host, reason in expectations.items():
            with self.subTest(host=host):
                self.assertEqual(strict._destination_policy(host, remote), reason)
                self.assertEqual(lan._destination_policy(host, remote), reason)
                self.assertIsNone(strict._destination_policy(host, local))
        # An embedded private address follows the LAN opt-in like the plain one.
        self.assertEqual(
            strict._destination_policy("2002:a00:1::", remote),
            "private network (embedded IPv4 10.0.0.1)",
        )
        self.assertNotEqual(lan._destination_policy("2002:a00:1::", remote), "private network")
        # Public IPv6 (and IPv4) still works for remote clients.
        for host in ("2a00:1450:4001:80e::200e", "2001:4860:4860::8888", "2606:4700::6810:84e5", "8.8.8.8"):
            with self.subTest(host=host):
                self.assertIsNone(strict._destination_policy(host, remote))
                self.assertIsNone(lan._destination_policy(host, remote))
        for host in ("2002:7f00:1::", "0.1.2.3"):
            self.assertIsNotNone(server._forbidden_reason(ipaddress.ip_address(host), allow_lan=True))
        self.assertIsNone(strict._destination_policy("example.com", remote))  # vetted on resolve

    async def test_direct_connections_vet_every_resolved_address(self) -> None:
        proxy = await self.start()
        async with Origin() as origin:
            # DNS rebinding: a name that resolves to loopback is refused for
            # remote clients even though the literal check cannot see it ...
            with self.assertRaises(server.UpstreamError) as caught:
                await proxy._open_direct("localhost", origin.port, restricted=True)
            self.assertIn("loopback", str(caught.exception))
            self.assertEqual(proxy.stats.policy_rejections, 1)
            # ... and the connection, when allowed, goes to the vetted address.
            reader, writer = await proxy._open_direct("localhost", origin.port, restricted=False)
            writer.write(b"ping")
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(4), IO_TIMEOUT), b"ping")
            writer.close()
            # A name resolving back to our own listener is a loop.
            with self.assertRaises(server.UpstreamError):
                await proxy._open_direct("localhost", proxy.bound_address[1], restricted=False)
        with self.assertRaises(ConnectionRefusedError):
            await proxy._open_direct("127.0.0.1", _free_port(), restricted=False)
        with self.assertRaises(server.UpstreamError):
            await proxy._open_direct("does-not-exist.invalid", 80, restricted=False)

    async def test_remote_client_end_to_end_via_peer_patch(self) -> None:
        proxy = await self.start()
        async with Origin() as origin:
            with mock.patch.object(proxy, "_peer_host", return_value="192.0.2.10"):
                status, _, body = await self.http(
                    proxy, f"CONNECT 127.0.0.1:{origin.port} HTTP/1.1\r\nHost: 127.0.0.1:{origin.port}\r\n\r\n"
                )
                self.assertEqual(status, 403)
                self.assertIn(b"loopback", body)
                reply = await self.socks(proxy, b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack(">H", origin.port))
                self.assertEqual(reply[:2], b"\x05\x02")
                port = proxy.bound_address[1]
                status, _, _ = await self.http(proxy, f"GET /__us-proxy/stats HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                self.assertEqual(status, 403)
                status, _, _ = await self.http(proxy, f"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                self.assertEqual(status, 403)

    def test_peer_from_own_address_counts_as_local(self) -> None:
        proxy = self.make()
        proxy._own_addresses = {ipaddress.ip_address("192.168.1.5")}
        self.assertTrue(proxy._peer_is_local(FakeWriter(("192.168.1.5", 4000))))
        self.assertFalse(proxy._peer_is_loopback(FakeWriter(("192.168.1.5", 4000))))
        self.assertFalse(proxy._peer_is_local(FakeWriter(("192.168.1.9", 4000))))
        self.assertFalse(proxy._peer_is_local(FakeWriter(None)))
        self.assertTrue(proxy._peer_is_local(FakeWriter(("::ffff:127.0.0.1", 4000))))

    async def test_loopback_bind_discovers_no_addresses(self) -> None:
        proxy = await self.start()
        self.assertEqual(proxy._own_addresses, set())
        found = await proxy._discover_own_addresses()
        self.assertIn(ipaddress.ip_address("127.0.0.1"), found)


# ---------------------------------------------------------------------------
# finding 5: Transfer-Encoding
# ---------------------------------------------------------------------------


class TransferEncodingTests(ServerTestCase):
    async def test_te_and_cl_together_is_rejected(self) -> None:
        proxy = await self.start()
        async with Origin("http") as origin:
            target = f"127.0.0.1:{origin.port}"
            status, _, _ = await self.http(
                proxy,
                f"POST http://{target}/tecl HTTP/1.1\r\nHost: {target}\r\n"
                "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello",
            )
            self.assertEqual(status, 400)
            status, _, _ = await self.http(
                proxy,
                f"POST http://{target}/te HTTP/1.1\r\nHost: {target}\r\n"
                "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            )
            self.assertEqual(status, 501)
            await asyncio.sleep(0.05)
            self.assertEqual(origin.requests, [])

    async def test_chunked_body_is_decoded_and_forwarded_with_content_length(self) -> None:
        proxy = await self.start()
        async with Origin("http") as origin:
            target = f"127.0.0.1:{origin.port}"
            status, _, body = await self.http(
                proxy,
                f"POST http://{target}/te HTTP/1.1\r\nHost: {target}\r\n"
                "Transfer-Encoding: chunked\r\nX-Keep: 1\r\n\r\n"
                "5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nTrailer: x\r\n\r\n",
            )
            self.assertEqual((status, body), (200, b"hello"))
            head = origin.requests[-1].decode("latin-1")
            self.assertIn("Content-Length: 11\r\n", head)
            self.assertNotIn("Transfer-Encoding", head)
            self.assertIn("X-Keep: 1\r\n", head)
            self.assertEqual(origin.bodies[-1], b"hello world")

    async def test_content_length_is_validated_and_canonicalised(self) -> None:
        proxy = await self.start()
        async with Origin("http") as origin:
            target = f"127.0.0.1:{origin.port}"
            # Values int() would take but the next hop may read differently.
            for value in ("5_0", "+50", "-0", "5 0", "0x32", "", "1" * 19, "5, 5"):
                with self.subTest(value=value):
                    status, _, _ = await self.http(
                        proxy,
                        f"POST http://{target}/cl HTTP/1.1\r\nHost: {target}\r\n"
                        f"Content-Length: {value}\r\n\r\n" + "A" * 50,
                    )
                    self.assertEqual(status, 400)
            # Unicode digits: int() takes them, the next hop may not.
            self.assertEqual(int("\u0665"), 5)
            self.assertIsNone(server._CONTENT_LENGTH.match("\u0665"))
            # Differing duplicates are a framing error ...
            status, _, _ = await self.http(
                proxy,
                f"POST http://{target}/cl HTTP/1.1\r\nHost: {target}\r\n"
                "Content-Length: 5\r\nContent-Length: 10\r\n\r\nAAAAAAAAAA",
            )
            self.assertEqual(status, 400)
            await asyncio.sleep(0.05)
            self.assertEqual(origin.requests, [])
            # ... identical ones collapse into a single canonical header.
            status, _, body = await self.http(
                proxy,
                f"POST http://{target}/cl HTTP/1.1\r\nHost: {target}\r\n"
                "Content-Length: 05\r\ncontent-length: 05\r\nX-Keep: 1\r\n\r\nhello",
            )
            self.assertEqual((status, body), (200, b"hello"))
            head = origin.requests[-1].decode("latin-1")
            self.assertEqual(head.lower().count("content-length:"), 1)
            self.assertIn("Content-Length: 5\r\n", head)
            # The canonical value replaces "05"; match the header, not the whole
            # head (the origin's ephemeral port can contain "05" too).
            self.assertNotRegex(head, r"(?i)content-length: 05\r\n")
            self.assertIn("X-Keep: 1\r\n", head)
            self.assertEqual(origin.bodies[-1], b"hello")
            # Content-Length: 0 is forwarded as such; no header means no header.
            status, _, _ = await self.http(
                proxy, f"POST http://{target}/cl HTTP/1.1\r\nHost: {target}\r\nContent-Length: 0\r\n\r\n"
            )
            self.assertEqual(status, 200)
            self.assertIn("Content-Length: 0\r\n", origin.requests[-1].decode("latin-1"))
            status, _, _ = await self.http(proxy, f"GET http://{target}/cl HTTP/1.1\r\nHost: {target}\r\n\r\n")
            self.assertEqual(status, 200)
            self.assertNotIn("content-length", origin.requests[-1].decode("latin-1").lower())

    async def test_chunked_body_limits_and_framing(self) -> None:
        proxy = await self.start()
        target = "127.0.0.1:1"
        status, _, _ = await self.http(
            proxy,
            f"POST http://{target}/te HTTP/1.1\r\nHost: {target}\r\nTransfer-Encoding: chunked\r\n\r\n"
            "zz\r\n",
        )
        self.assertEqual(status, 400)
        status, _, _ = await self.http(
            proxy,
            f"POST http://{target}/te HTTP/1.1\r\nHost: {target}\r\nTransfer-Encoding: chunked\r\n\r\n"
            f"{server.MAX_BODY_BYTES + 1:x}\r\n",
        )
        self.assertEqual(status, 413)
        status, _, _ = await self.http(
            proxy,
            f"POST http://{target}/te HTTP/1.1\r\nHost: {target}\r\nTransfer-Encoding: chunked\r\n\r\n"
            "2\r\nabXX",
        )
        self.assertEqual(status, 400)

    async def test_connect_tunnels_are_unaffected(self) -> None:
        proxy = await self.start()
        async with Origin() as origin:
            reader, writer = await self.open(proxy)
            writer.write(
                f"CONNECT 127.0.0.1:{origin.port} HTTP/1.1\r\nTransfer-Encoding: chunked\r\n"
                "Content-Length: 3\r\n\r\n".encode()
            )
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), IO_TIMEOUT)
            self.assertTrue(head.startswith(b"HTTP/1.1 200"))
            writer.write(b"raw")
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(3), IO_TIMEOUT), b"raw")
            writer.close()


# ---------------------------------------------------------------------------
# finding 7: resource caps
# ---------------------------------------------------------------------------


class ResourceCapTests(ServerTestCase):
    async def test_global_connection_cap_answers_in_protocol(self) -> None:
        proxy = await self.start(max_connections=2)
        held = [await self.open(proxy) for _ in range(2)]
        try:
            await asyncio.sleep(0.05)
            self.assertEqual(proxy._connections, 2)
            reader, writer = await self.open(proxy)
            writer.write(b"GET http://example.com/ HTTP/1.1\r\n\r\n")
            await writer.drain()
            status, _, body = await _read_response(reader)
            writer.close()
            self.assertEqual(status, 503)
            self.assertIn(b"Too many connections", body)
            reader, writer = await self.open(proxy)
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.read(16), IO_TIMEOUT), b"\x05\xff")
            writer.close()
            # A silent client is turned away after the short peek timeout too.
            with mock.patch.object(server, "OVERLOAD_PEEK_TIMEOUT", 0.05):
                reader, writer = await self.open(proxy)
                status, _, _ = await _read_response(reader)
                writer.close()
            self.assertEqual(status, 503)
            self.assertEqual(proxy.stats.overloaded, 3)
            self.assertEqual(proxy.stats.total, 2)
        finally:
            for _, writer in held:
                writer.close()
        await asyncio.sleep(0.05)
        self.assertEqual(proxy._connections, 0)
        self.assertEqual(proxy._peer_connections, {})
        # Capacity is back.
        port = proxy.bound_address[1]
        status, _, _ = await self.http(proxy, f"GET /__us-proxy/stats HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
        self.assertEqual(status, 200)

    async def test_per_peer_cap_applies_to_remote_peers_only(self) -> None:
        proxy = await self.start(max_connections_per_peer=1)
        # Loopback clients share one address when the proxy is the system
        # proxy; only the global cap applies to them.
        held = []
        try:
            for _ in range(3):
                held.append(await self.open(proxy))
            await asyncio.sleep(0.05)
            self.assertEqual(proxy._peer_connections, {"127.0.0.1": 3})
            port = proxy.bound_address[1]
            status, _, _ = await self.http(
                proxy, f"GET /__us-proxy/stats HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            )
            self.assertEqual(status, 200)
            self.assertEqual(proxy.stats.overloaded, 0)
        finally:
            for _, writer in held:
                writer.close()
        await asyncio.sleep(0.05)
        self.assertEqual(proxy._peer_connections, {})
        # A remote address at the cap is refused; a different one is not.
        proxy._peer_connections[REMOTE_PEER[0]] = 1
        self.assertTrue(proxy._over_capacity(REMOTE_PEER[0], local=False))
        self.assertFalse(proxy._over_capacity("198.51.100.7", local=False))
        self.assertFalse(proxy._over_capacity(REMOTE_PEER[0], local=True))
        writer = FakeWriter(REMOTE_PEER)
        await proxy._handle_client(make_reader(b"GET / HTTP/1.1\r\n\r\n"), writer)
        self.assertEqual(writer.status, 503)
        self.assertEqual(proxy.stats.overloaded, 1)
        self.assertEqual(proxy._peer_connections, {REMOTE_PEER[0]: 1})
        # The global cap still binds loopback clients.
        proxy._peer_connections.clear()
        proxy._connections = proxy.max_connections
        self.assertTrue(proxy._over_capacity("127.0.0.1", local=True))
        proxy._connections = 0

    async def test_run_server_threads_the_per_peer_cap(self) -> None:
        captured: Dict[str, Any] = {}

        class Fake(USProxyServer):
            def __init__(self, **kwargs: Any) -> None:
                captured.update(kwargs)
                raise RuntimeError("stop here")

        with mock.patch.object(server, "USProxyServer", Fake):
            with self.assertRaises(RuntimeError):
                server.run_server(host="127.0.0.1", port=0, mode="direct", max_connections_per_peer=7)
        self.assertEqual(captured["max_connections_per_peer"], 7)
        self.assertEqual(captured["max_connections"], server.MAX_CONNECTIONS)

    async def test_idle_tunnel_is_closed_but_traffic_keeps_it_alive(self) -> None:
        self.assertIsNone(self.make(idle_timeout=0).idle_timeout)
        # Ping well inside the idle window: a loaded CI runner can stall the
        # loop for several hundred milliseconds between iterations, and the
        # tunnel must not be torn down because of that.
        idle_timeout = 1.0
        proxy = await self.start(idle_timeout=idle_timeout)
        async with Origin() as origin:
            reader, writer = await self.open(proxy)
            writer.write(f"CONNECT 127.0.0.1:{origin.port} HTTP/1.1\r\n\r\n".encode())
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), IO_TIMEOUT)
            self.assertTrue(head.startswith(b"HTTP/1.1 200"))
            started = time.monotonic()
            for _ in range(5):
                await asyncio.sleep(idle_timeout / 4)
                writer.write(b"ping")
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.readexactly(4), IO_TIMEOUT), b"ping")
            self.assertGreater(time.monotonic() - started, idle_timeout)  # lived past the idle timeout
            # Now go quiet: the proxy tears the tunnel down.
            self.assertEqual(await asyncio.wait_for(reader.read(), IO_TIMEOUT), b"")
            writer.close()

    async def test_pipe_records_activity(self) -> None:
        activity = [0.0]
        writer = FakeWriter()
        await USProxyServer._pipe(make_reader(b"data"), writer, None, activity)
        self.assertGreater(activity[0], 0.0)
        self.assertEqual(bytes(writer.data), b"data")

    async def test_close_does_not_wait_for_idle_clients(self) -> None:
        proxy = await self.start()
        async with Origin() as origin:
            idle_reader, idle_writer = await self.open(proxy)
            tunnel_reader, tunnel_writer = await self.open(proxy)
            tunnel_writer.write(f"CONNECT 127.0.0.1:{origin.port} HTTP/1.1\r\n\r\n".encode())
            await tunnel_writer.drain()
            await asyncio.wait_for(tunnel_reader.readuntil(b"\r\n\r\n"), IO_TIMEOUT)
            started = time.monotonic()
            await proxy.close()
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertEqual(await asyncio.wait_for(idle_reader.read(), IO_TIMEOUT), b"")
            self.assertEqual(await asyncio.wait_for(tunnel_reader.read(), IO_TIMEOUT), b"")
            idle_writer.close()
            tunnel_writer.close()
        self.assertFalse(proxy.state_file.exists())
        self.assertEqual(proxy._clients, set())


# ---------------------------------------------------------------------------
# finding 8: local endpoints
# ---------------------------------------------------------------------------


class LocalEndpointTests(ServerTestCase):
    async def serve(self, proxy: USProxyServer, raw: str, peer: Tuple[str, int]) -> FakeWriter:
        writer = FakeWriter(peer)
        self.assertTrue(await proxy._serve_local(server._parse_request(raw.encode("latin-1")), writer))
        return writer

    async def test_us_proxy_endpoints_need_loopback_or_credentials_without_auth_too(self) -> None:
        proxy = self.make(port=8080, rules=RuleSet.parse("direct corp.test"))
        for path in ("/__us-proxy/stats", "/__us-proxy/rules", "/__us-proxy/route?host=a"):
            with self.subTest(path=path):
                remote = await self.serve(proxy, f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n", REMOTE_PEER)
                self.assertEqual(remote.status, 403)
                self.assertNotIn(b"corp.test", remote.body)
                local = await self.serve(proxy, f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n", LOCAL_PEER)
                self.assertEqual(local.status, 200)
        self.assertEqual(proxy.stats.policy_rejections, 3)
        # A peer connecting from one of the host's own addresses is local.
        proxy._own_addresses = {ipaddress.ip_address("192.168.1.5")}
        own = await self.serve(proxy, "GET /__us-proxy/stats HTTP/1.1\r\n\r\n", ("192.168.1.5", 4000))
        self.assertEqual(own.status, 200)

    async def test_pac_comment_stripping_and_public_flag(self) -> None:
        rules = RuleSet.parse("direct corp.test\nblock 10.0.0.0/8")
        self.assertIn("(line 1)", rules.to_pac("h", 1))
        bare = rules.to_pac("h", 1, comments=False)
        self.assertNotIn("(line", bare)
        self.assertNotIn("built-in", bare)
        self.assertIn('suffix("corp.test")', bare)
        self.assertIn('in4("10.0.0.0", 8)', bare)
        self.assertNotIn("skipped", bare)

        proxy = self.make(port=8080, public_pac=True, rules=rules)
        writer = await self.serve(proxy, "GET /wpad.dat HTTP/1.1\r\nHost: 192.168.1.5:8080\r\n\r\n", REMOTE_PEER)
        self.assertEqual(writer.status, 200)
        self.assertNotIn(b"(line 1)", writer.body)
        self.assertIn(b'"PROXY 192.168.1.5:8080"', writer.body)
        closed = self.make(port=8080, rules=rules)
        writer = await self.serve(closed, "GET /wpad.dat HTTP/1.1\r\nHost: 192.168.1.5:8080\r\n\r\n", REMOTE_PEER)
        self.assertEqual(writer.status, 403)

    def test_basic_check_is_false_without_configured_auth(self) -> None:
        proxy = self.make()
        self.assertFalse(proxy._check_basic("Basic "))
        self.assertFalse(proxy._check_basic("Basic ="))
        self.assertFalse(proxy._local_credentials_ok(server._parse_request(b"GET / HTTP/1.1\r\nAuthorization: Basic AA==\r\n\r\n")))


# ---------------------------------------------------------------------------
# finding 4: state file and ``us-proxy stop``
# ---------------------------------------------------------------------------


def _wait_proc_start(pid: int, timeout: float = 2.0) -> Optional[str]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        start = server.process_start_time(pid)
        if start is not None:
            return start
        time.sleep(0.01)
    return server.process_start_time(pid)


class StateFileTests(ServerTestCase):
    async def test_state_records_process_start_and_stats_report_pid(self) -> None:
        proxy = await self.start()
        state = server.read_state(proxy.state_file)
        self.assertEqual(state["pid"], os.getpid())
        self.assertEqual(state["host"], "127.0.0.1")
        self.assertEqual(state["port"], proxy.bound_address[1])
        expected = server.process_start_time(os.getpid())
        if expected is not None:
            self.assertEqual(state["proc_start"], expected)
        self.assertEqual(proxy.stats_snapshot()["pid"], os.getpid())

    def test_process_start_time_is_stable_and_differs_per_process(self) -> None:
        mine = server.process_start_time(os.getpid())
        if mine is None:
            self.skipTest("no ps or /proc on this platform")
        self.assertEqual(server.process_start_time(os.getpid()), mine)
        proc = subprocess.Popen(["sleep", "30"])
        try:
            other = _wait_proc_start(proc.pid)
            self.assertIsNotNone(other)
        finally:
            proc.kill()
            proc.wait()
        self.assertIsNone(server.process_start_time(2**22 - 1))

    def test_clear_own_state_only_removes_this_processes_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proxy.state"
            path.write_text(json.dumps({"pid": os.getpid() + 100000}), encoding="utf-8")
            server._clear_own_state(path)
            self.assertTrue(path.exists())
            path.write_text(json.dumps({"pid": os.getpid()}), encoding="utf-8")
            server._clear_own_state(path)
            self.assertFalse(path.exists())
            server._clear_own_state(path)  # already gone: no error


class CliStopIdentityTests(unittest.TestCase):
    """``stop`` must never signal a PID it cannot tie to the proxy."""

    def _state(self, proc: subprocess.Popen, **extra: Any) -> Dict[str, Any]:
        state = {"pid": proc.pid, "host": "127.0.0.1", "port": _free_port(), "mode": "direct"}
        state.update(extra)
        return state

    def _run_stop(self, state: Dict[str, Any]) -> Tuple[int, str]:
        with mock.patch.object(cli, "read_state", return_value=state):
            with mock.patch.object(cli, "_stats_pid", return_value=None):
                with mock.patch.object(cli, "clear_state") as clear:
                    with redirect_stdout(io.StringIO()):
                        with redirect_stderr(io.StringIO()) as stderr:
                            code = cli.main(["stop"])
        clear.assert_called_once()
        return code, stderr.getvalue()

    def test_stop_does_not_kill_an_unrelated_process(self) -> None:
        proc = subprocess.Popen(["sleep", "30"])
        try:
            state = self._state(proc, proc_start=_wait_proc_start(proc.pid))
            code, stderr = self._run_stop(state)
            self.assertEqual(code, 1)
            self.assertIn("Stale state file", stderr)
            time.sleep(0.05)
            self.assertIsNone(proc.poll(), "us-proxy stop killed an unrelated process")
            self.assertFalse(cli._state_is_proxy(state))
            # Even a matching start time is not enough without a us_proxy command line.
            self.assertFalse(cli._state_is_proxy(dict(state, proc_start=None)))
        finally:
            proc.kill()
            proc.wait()

    def test_stop_kills_a_verified_proxy_process(self) -> None:
        if server.process_start_time(os.getpid()) is None:
            self.skipTest("no ps on this platform")
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", "us-proxy"])
        try:
            state = self._state(proc, proc_start=_wait_proc_start(proc.pid))
            with mock.patch.object(cli, "_stats_pid", return_value=None):
                self.assertTrue(cli._state_is_proxy(state))
                # A recorded start time that does not match means a recycled PID.
                self.assertFalse(cli._state_is_proxy(dict(state, proc_start="Thu Jan  1 00:00:00 1970")))
                # No recorded start time, or none the OS can report: fail closed.
                self.assertFalse(cli._state_is_proxy(dict(state, proc_start=None)))
                self.assertFalse(cli._state_is_proxy({k: v for k, v in state.items() if k != "proc_start"}))
                with mock.patch.object(cli, "process_start_time", return_value=None):
                    self.assertFalse(cli._state_is_proxy(state))
            # Reap the child as soon as SIGTERM ends it so os.kill(pid, 0)
            # does not see a zombie and wait out the full STOP_TIMEOUT.
            reaper = threading.Thread(target=proc.wait, daemon=True)
            reaper.start()
            code, _ = self._run_stop(state)
            reaper.join(timeout=5)
            self.assertEqual(code, 0)
            self.assertIsNotNone(proc.returncode)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_stop_fails_closed_without_a_recorded_start_time(self) -> None:
        # A legacy state file (no proc_start, written by 3.5.0 or older) whose
        # PID now belongs to a process that names us-proxy on its command
        # line, while nothing answers on the recorded port: a recycled PID.
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", "us-proxy"])
        try:
            _wait_proc_start(proc.pid)
            state = self._state(proc)
            state.pop("proc_start", None)
            with mock.patch.object(cli, "_stats_pid", return_value=None):
                self.assertFalse(cli._state_is_proxy(state))  # the recorded port is free
                # The same legacy file while the old daemon still answers on
                # its port: that is the proxy, and ``stop`` must still work.
                with mock.patch.object(cli, "_stats_reachable", return_value=True) as reach:
                    self.assertTrue(cli._state_is_proxy(state))
                reach.assert_called_once_with(state)
                # A recorded start time is decisive on its own.
                with mock.patch.object(cli, "_stats_reachable", return_value=True):
                    self.assertFalse(cli._state_is_proxy(dict(state, proc_start="Thu Jan  1 00:00:00 1970")))
            code, stderr = self._run_stop(state)
            self.assertEqual(code, 1)
            self.assertIn("Stale state file", stderr)
            time.sleep(0.05)
            self.assertIsNone(proc.poll(), "us-proxy stop killed a process it could not verify")
        finally:
            proc.kill()
            proc.wait()

    def test_stats_pid_settles_identity(self) -> None:
        state = {"pid": 4242, "host": "127.0.0.1", "port": 1, "proc_start": "Mon Jan  1 00:00:00 2024"}
        with mock.patch.object(cli, "_stats_pid", return_value=4242):
            with mock.patch.object(cli, "_process_command") as command:
                self.assertTrue(cli._state_is_proxy(state))
        command.assert_not_called()
        with mock.patch.object(cli, "_stats_pid", return_value=7):
            self.assertFalse(cli._state_is_proxy(state))
        with mock.patch.object(cli, "_stats_pid", return_value=None):
            with mock.patch.object(cli, "_process_command", return_value=None):
                self.assertFalse(cli._state_is_proxy(state))
            with mock.patch.object(cli, "_process_command", return_value="python -m us_proxy.cli start"):
                with mock.patch.object(cli, "process_start_time", return_value=state["proc_start"]):
                    self.assertTrue(cli._state_is_proxy(state))
                    # Without a recorded start time nothing but the stats PID settles it.
                    self.assertFalse(cli._state_is_proxy({k: v for k, v in state.items() if k != "proc_start"}))
                with mock.patch.object(cli, "process_start_time", return_value=None):
                    self.assertFalse(cli._state_is_proxy(state))
                with mock.patch.object(cli, "process_start_time", return_value="Tue Jan  2 00:00:00 2024"):
                    self.assertFalse(cli._state_is_proxy(state))
        self.assertFalse(cli._state_is_proxy({}))

    def test_process_command_keeps_a_long_command_line_whole(self) -> None:
        # Linux ps cuts ``command=`` at 80 columns without -ww, which used to
        # drop the trailing us-proxy token on a runner with a long python path.
        padding = "x" * 120
        proc = subprocess.Popen(
            [sys.executable, "-c", f"import time; time.sleep(30)  # {padding}", "us-proxy"]
        )
        try:
            _wait_proc_start(proc.pid)
            command = cli._process_command(proc.pid)
        finally:
            proc.kill()
            proc.wait()
        assert command is not None
        self.assertGreater(len(command), 80)
        self.assertTrue(command.endswith(" us-proxy"), command)
        self.assertIn(padding, command)
        self.assertIsNotNone(cli._PROXY_COMMAND.search(command))

    def test_process_command_reads_proc_cmdline_first(self) -> None:
        real_open = open
        cmdlines = {
            "/proc/4242/cmdline": b"/opt/python/bin/python\0-m\0us_proxy\0start\0",
            "/proc/4343/cmdline": b"",  # a zombie or kernel thread
        }

        def fake_open(path: Any, *args: Any, **kwargs: Any) -> Any:
            if str(path) in cmdlines:
                return io.BytesIO(cmdlines[str(path)])
            if str(path).startswith("/proc/"):
                raise FileNotFoundError(path)
            return real_open(path, *args, **kwargs)

        ps = subprocess.CompletedProcess([], 0, stdout="/usr/bin/python3 -m us_proxy start\n", stderr="")
        with mock.patch("builtins.open", side_effect=fake_open):
            with mock.patch.object(cli.subprocess, "run", return_value=ps) as run:
                self.assertEqual(cli._process_command(4242), "/opt/python/bin/python -m us_proxy start")
                self.assertIsNone(cli._process_command(4343))
                run.assert_not_called()
                # No /proc (macOS): ps, told not to truncate the line.
                self.assertEqual(cli._process_command(4444), "/usr/bin/python3 -m us_proxy start")
        self.assertEqual(run.call_args.args[0], ["ps", "-ww", "-o", "command=", "-p", "4444"])

    def test_proxy_command_line_is_matched_as_a_token(self) -> None:
        for command in (
            "/usr/bin/python3 -m us_proxy.cli start --daemon",
            "python -m us_proxy start",
            "./us-proxy start",
            "/Applications/FreeVPN.app/Contents/Resources/us-proxy start",
            "us-proxy",
            "python3 us_proxy/cli.py start",
            "python3 /opt/app/us_proxy/cli.py start",
        ):
            with self.subTest(command=command):
                self.assertIsNotNone(cli._PROXY_COMMAND.search(command))
        for command in (
            "vim us_proxy/server.py",
            "sleep us_proxy fake 60",
            "python3 -c pass us_proxy",
            "python3 -m us_proxy_tools",
            "notus-proxy start",
            "cat us-proxy.log",
            "python3 -m pytest tests/test_us_proxy.py",
        ):
            with self.subTest(command=command):
                self.assertIsNone(cli._PROXY_COMMAND.search(command))
        self.assertIsNone(cli._stats_pid({"host": "127.0.0.1", "port": _free_port()}))

    def test_stats_pid_reads_the_live_proxy(self) -> None:
        async def scenario() -> Optional[int]:
            with tempfile.TemporaryDirectory() as tmp:
                proxy = USProxyServer(host="127.0.0.1", port=0, mode="direct", state_dir=tmp)
                await proxy.start()
                try:
                    host, port = proxy.bound_address
                    return await asyncio.to_thread(cli._stats_pid, {"host": host, "port": port})
                finally:
                    await proxy.close()

        self.assertEqual(asyncio.run(scenario()), os.getpid())


# ---------------------------------------------------------------------------
# finding 6: credentials on argv, --auth-file, exposure warning
# ---------------------------------------------------------------------------


class CliAuthTests(unittest.TestCase):
    def _start(self, argv: List[str], env: Optional[Dict[str, str]] = None):
        with mock.patch.dict(os.environ, env or {}, clear=False):
            os.environ.pop("US_PROXY_AUTH", None) if not env else None
            with mock.patch.object(cli, "run_server") as run_server:
                with mock.patch.object(cli, "_install_signal_handlers", return_value={}):
                    with mock.patch.object(cli, "_restore_signal_handlers"):
                        with redirect_stdout(io.StringIO()):
                            with redirect_stderr(io.StringIO()) as stderr:
                                code = cli.main(["start", "--mode", "direct", *argv])
        return code, run_server, stderr.getvalue()

    def test_auth_on_argv_warns(self) -> None:
        code, run_server, stderr = self._start(["--auth", "alice:s3cret"])
        self.assertEqual(code, 0)
        self.assertEqual(run_server.call_args.kwargs["auth"], "alice:s3cret")
        self.assertIn("process list", stderr)
        code, _, stderr = self._start([], env={"US_PROXY_AUTH": "bob:hunter2"})
        self.assertEqual(code, 0)
        self.assertNotIn("process list", stderr)

    def test_auth_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "auth"
            path.write_text("# proxy login\n\ncarol:pa:ss\n", encoding="utf-8")
            os.chmod(path, 0o600)
            code, run_server, stderr = self._start(["--auth-file", str(path)])
            self.assertEqual(code, 0)
            self.assertEqual(run_server.call_args.kwargs["auth"], "carol:pa:ss")
            self.assertEqual(stderr, "")
            os.chmod(path, 0o644)
            code, _, stderr = self._start(["--auth-file", str(path)])
            self.assertEqual(code, 0)
            self.assertIn("chmod 600", stderr)
            path.write_text("nocolon\n", encoding="utf-8")
            code, run_server, stderr = self._start(["--auth-file", str(path)])
            self.assertEqual(code, 1)
            run_server.assert_not_called()
            self.assertIn("USER:PASS", stderr)
            code, _, stderr = self._start(["--auth-file", str(Path(tmp) / "missing")])
            self.assertEqual(code, 1)
            self.assertIn("cannot read", stderr)

    def test_exposed_listener_without_auth_warns(self) -> None:
        code, _, stderr = self._start(["--host", "0.0.0.0"])
        self.assertEqual(code, 0)
        self.assertIn("without authentication", stderr)
        code, _, stderr = self._start(["--host", "0.0.0.0", "--auth", "a:b"])
        self.assertNotIn("without authentication", stderr)
        code, _, stderr = self._start(["--host", "127.0.0.1"])
        self.assertEqual(stderr, "")

    def test_new_flags_reach_run_server_and_the_daemon_command(self) -> None:
        code, run_server, _ = self._start([
            "--allow-lan-destinations", "--public-pac", "--max-connections", "64",
            "--max-connections-per-peer", "8", "--idle-timeout", "30",
        ])
        self.assertEqual(code, 0)
        kwargs = run_server.call_args.kwargs
        self.assertTrue(kwargs["allow_lan_destinations"])
        self.assertTrue(kwargs["public_pac"])
        self.assertEqual(kwargs["max_connections"], 64)
        self.assertEqual(kwargs["max_connections_per_peer"], 8)
        self.assertEqual(kwargs["idle_timeout"], 30.0)
        code, run_server, _ = self._start(["--idle-timeout", "0"])
        self.assertIsNone(run_server.call_args.kwargs["idle_timeout"])
        code, run_server, _ = self._start([])
        for key in (
            "allow_lan_destinations", "public_pac", "max_connections", "max_connections_per_peer", "idle_timeout",
        ):
            self.assertNotIn(key, run_server.call_args.kwargs)
        self.assertEqual(
            cli.build_parser().parse_args(["start"]).max_connections_per_peer, server.MAX_CONNECTIONS_PER_PEER
        )

        state = {"pid": 4242, "host": "0.0.0.0", "port": 8080, "mode": "direct"}
        with tempfile.TemporaryDirectory() as tmp:
            auth_file = Path(tmp) / "auth"
            auth_file.write_text("u:p\n", encoding="utf-8")
            os.chmod(auth_file, 0o600)
            with mock.patch.object(cli.subprocess, "Popen", return_value=mock.Mock(poll=lambda: None)) as popen:
                with mock.patch.object(cli, "read_state", return_value={}):
                    with mock.patch.object(cli, "_wait_for_state", return_value=state):
                        with redirect_stdout(io.StringIO()):
                            with redirect_stderr(io.StringIO()):
                                code = cli.main([
                                    "start", "--daemon", "--host", "0.0.0.0", "--auth-file", str(auth_file),
                                    "--allow-lan-destinations", "--public-pac",
                                    "--max-connections", "64", "--max-connections-per-peer", "8",
                                    "--idle-timeout", "30",
                                ])
        self.assertEqual(code, 0)
        command = popen.call_args.args[0]
        self.assertIn("--allow-lan-destinations", command)
        self.assertIn("--public-pac", command)
        self.assertEqual(command[command.index("--max-connections") + 1], "64")
        self.assertEqual(command[command.index("--max-connections-per-peer") + 1], "8")
        self.assertEqual(command[command.index("--idle-timeout") + 1], "30.0")
        self.assertEqual(command[command.index("--auth-file") + 1], str(auth_file))
        self.assertNotIn("--auth", command)
        self.assertNotIn("US_PROXY_AUTH", popen.call_args.kwargs["env"])


# ---------------------------------------------------------------------------
# findings 9 and 10: pool admission and Tor liveness
# ---------------------------------------------------------------------------


class PoolAndTorTests(unittest.TestCase):
    def test_cache_load_drops_internal_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cache.json"
            path.write_text(json.dumps({
                "version": pool_mod.CACHE_VERSION, "country": "US", "saved_at": time.time(),
                "proxies": [{"host": "127.0.0.1", "port": 9051}, {"host": "10.0.0.5", "port": 80},
                            {"host": "8.8.8.8", "port": 80}],
            }), encoding="utf-8")
            pool = pool_mod.ProxyPool(sources=[])
            self.assertEqual(pool.attach_cache(path), 1)
            self.assertEqual(pool.list_proxies()[0].host, "8.8.8.8")

    def test_tor_running_cache_expires(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(data_dir=tmp, which=lambda name: None)
            backend.pid_file.write_text("4242", encoding="utf-8")
            with mock.patch.object(tor_backend, "_pid_alive", return_value=True):
                with mock.patch.object(tor_backend, "_process_name", return_value="tor") as name:
                    with mock.patch.object(tor_backend, "_port_open", return_value=True):
                        self.assertTrue(backend.is_running())
                        self.assertTrue(backend.is_running())
            self.assertEqual(name.call_count, 1)  # second answer came from the cache
            backend._running_cache = (None, 0.0, False)
            with mock.patch.object(tor_backend, "_pid_alive", return_value=True):
                with mock.patch.object(tor_backend, "_process_name", return_value="sleep"):
                    with mock.patch.object(tor_backend, "_port_open", return_value=True):
                        self.assertFalse(backend.is_running())
            self.assertFalse(tor_backend._pid_is_tor(2**22 - 1))

    def test_pid_is_tor_matches_the_executable_name_exactly(self) -> None:
        with mock.patch.object(tor_backend, "_pid_alive", return_value=True):
            for name in ("tor", "Tor", "tor.real", "/opt/homebrew/bin/tor", "/usr/bin/tor.real"):
                with self.subTest(name=name):
                    with mock.patch.object(tor_backend, "_process_name", return_value=name):
                        self.assertTrue(tor_backend._pid_is_tor(4242))
            for name in (
                "monitor", "editor", "storaged", "/usr/libexec/storaged", "Activity Monitor",
                "orchestrator", "tor-browser", "tord", "torrent", "python3", "",
            ):
                with self.subTest(name=name):
                    with mock.patch.object(tor_backend, "_process_name", return_value=name):
                        self.assertFalse(tor_backend._pid_is_tor(4242))
        # stop() must leave a recycled PID with a tor-like name alone.
        with tempfile.TemporaryDirectory() as tmp:
            backend = tor_backend.TorBackend(data_dir=tmp, which=lambda name: None)
            backend.pid_file.write_text("4242", encoding="utf-8")
            with mock.patch.object(tor_backend, "_pid_alive", return_value=True):
                with mock.patch.object(tor_backend, "_process_name", return_value="monitor"):
                    with mock.patch.object(tor_backend.os, "kill") as kill:
                        self.assertFalse(backend.stop())
            kill.assert_not_called()

    def test_process_name_of_this_process(self) -> None:
        name = tor_backend._process_name(os.getpid())
        if name is None:
            self.skipTest("no ps on this platform")
        self.assertIn("python", os.path.basename(name).lower())
        self.assertIsNone(tor_backend._process_name(2**22 - 1))


if __name__ == "__main__":
    unittest.main()
