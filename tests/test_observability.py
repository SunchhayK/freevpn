"""Offline tests for diagnostics, leak test, metrics, logging and their CLI/API surfaces.

Every socket, DNS lookup, HTTP request and subprocess is patched out, so the
suite never touches the network and runs in well under a second.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import logging
import math
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest import mock

from us_proxy import __version__, cli, diagnostics, geo, leaktest, metrics, web_routes
from us_proxy import log as user_log
from us_proxy.commands import doctor_cmd
from us_proxy.web_routes import observability


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _name(name: str) -> bytes:
    return leaktest.encode_name(name)


def _rr(name: bytes, rtype: int, rdata: bytes, ttl: int = 60) -> bytes:
    return name + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata


def _response(
    txid: int,
    answers: List[bytes],
    *,
    qname: str = "example.com",
    qtype: int = leaktest.QTYPE_A,
    flags: int = 0x8180,
) -> bytes:
    header = struct.pack("!HHHHHH", txid, flags, 1, len(answers), 0, 0)
    return header + _name(qname) + struct.pack("!HH", qtype, 1) + b"".join(answers)


def _txt(*strings: str) -> bytes:
    return b"".join(bytes([len(s)]) + s.encode() for s in strings)


class FakeGateway:
    def __init__(self, status: Any = None, **extra: Any) -> None:
        self._status = {} if status is None else status
        self.calls: List[str] = []
        for key, value in extra.items():
            setattr(self, key, value)

    def status(self, *, check_egress: bool = False) -> Any:
        self.calls.append("status")
        if isinstance(self._status, Exception):
            raise self._status
        return self._status


class FakeRequest:
    def __init__(self) -> None:
        self.sent: List[Any] = []

    def _send_bytes(self, body: bytes, content_type: str, **kwargs: Any) -> None:
        self.sent.append((body, content_type))

    def _send_json(self, payload: Dict[str, Any], status: int = 200) -> None:
        self.sent.append((payload, status))


def _capture(fn, *args, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = fn(*args, **kwargs)
    return code, out.getvalue(), err.getvalue()


SAMPLE_REPORT = {
    "ok": False,
    "checks": [
        diagnostics.make_check("python", "Python version", "pass", "3.12"),
        diagnostics.make_check("dns", "DNS resolution", "fail", "no answer", "check DNS"),
        diagnostics.make_check("ipv6", "IPv6", "warn", "broken", "turn it off"),
    ],
}


# ---------------------------------------------------------------------------
# diagnostics: framework
# ---------------------------------------------------------------------------


class DiagnosticsFrameworkTests(unittest.TestCase):
    def test_make_check_shape_and_unknown_status(self) -> None:
        check = diagnostics.make_check("x", "X", "bogus", None, None)
        self.assertEqual(set(check), {"id", "label", "status", "detail", "hint"})
        self.assertEqual(check["status"], "fail")
        self.assertEqual(check["detail"], "")

    def test_run_checks_order_coercion_crash_and_timeout(self) -> None:
        def slow():
            time.sleep(0.12)
            return "pass", "", ""

        def boom():
            raise RuntimeError("bad")

        specs = [
            diagnostics.CheckSpec("a", "A", lambda: ("pass", "ok", "")),
            diagnostics.CheckSpec("b", "B", lambda: {"status": "warn", "detail": "d"}),
            diagnostics.CheckSpec("c", "C", lambda: 42),
            diagnostics.CheckSpec("d", "D", boom),
            diagnostics.CheckSpec("e", "E", slow, 0.02, "fail", "net hint"),
        ]
        seen = []
        results = diagnostics.run_checks(specs, observer=lambda *a: seen.append(a))
        self.assertEqual([r["id"] for r in results], list("abcde"))
        self.assertEqual([r["status"] for r in results], ["pass", "warn", "warn", "warn", "fail"])
        self.assertIn("check crashed: RuntimeError: bad", results[3]["detail"])
        self.assertIn("timed out", results[4]["detail"])
        self.assertEqual(results[4]["hint"], "net hint")
        self.assertEqual([s[0] for s in seen], list("abcde"))

    def test_observer_errors_are_swallowed(self) -> None:
        def observer(*_):
            raise ValueError("observer bug")

        results = diagnostics.run_checks(
            [diagnostics.CheckSpec("a", "A", lambda: ("pass", "", ""))], observer=observer
        )
        self.assertEqual(results[0]["status"], "pass")

    def test_report_and_exit_codes(self) -> None:
        mk = diagnostics.make_check
        self.assertEqual(diagnostics.exit_code(diagnostics.build_report([mk("a", "A", "pass")])), 0)
        warn = diagnostics.build_report([mk("a", "A", "pass"), mk("b", "B", "warn")])
        self.assertTrue(warn["ok"])
        self.assertEqual(diagnostics.exit_code(warn), 1)
        fail = diagnostics.build_report([mk("a", "A", "warn"), mk("b", "B", "fail")])
        self.assertFalse(fail["ok"])
        self.assertEqual(diagnostics.exit_code(fail), 2)
        self.assertEqual(diagnostics.exit_code({}), 0)
        self.assertEqual(diagnostics.worst_status([{"status": "weird"}]), "fail")

    def test_format_report(self) -> None:
        text = diagnostics.format_report(SAMPLE_REPORT, title="T")
        self.assertTrue(text.startswith("T\n="))
        self.assertIn("[FAIL] DNS resolution", text)
        self.assertIn("-> check DNS", text)
        self.assertIn("1 passed, 1 warnings, 1 failed", text)
        self.assertEqual(diagnostics.format_report({"checks": []}).splitlines()[-1], "0 passed, 0 warnings, 0 failed")


# ---------------------------------------------------------------------------
# diagnostics: host checks
# ---------------------------------------------------------------------------


class HostCheckTests(unittest.TestCase):
    def test_check_python(self) -> None:
        self.assertEqual(diagnostics.check_python((3, 12, 1))[0], "pass")
        status, detail, hint = diagnostics.check_python((3, 9, 0))
        self.assertEqual(status, "fail")
        self.assertIn("3.11", hint)

    def test_binary_check(self) -> None:
        self.assertEqual(
            diagnostics._binary_check("x", None, [], needed=True, purpose="p", hint="h"), ("warn", "x not found (needed for p)", "h")
        )
        self.assertEqual(diagnostics._binary_check("x", None, [], needed=False, purpose="p", hint="h")[0], "pass")
        with mock.patch.object(diagnostics, "_binary_version", return_value="x 1.0"):
            self.assertEqual(
                diagnostics._binary_check("x", "/bin/x", [], needed=True, purpose="p", hint="h")[1], "/bin/x - x 1.0"
            )

    def test_binary_version_uses_first_line_and_survives_errors(self) -> None:
        done = subprocess.CompletedProcess([], 1, stdout="", stderr="\n  OpenVPN 2.6  \nmore")
        with mock.patch.object(diagnostics, "_run", return_value=done):
            self.assertEqual(diagnostics._binary_version("/x", ["--version"]), "OpenVPN 2.6")
        with mock.patch.object(diagnostics, "_run", side_effect=OSError("nope")):
            self.assertEqual(diagnostics._binary_version("/x", []), "")

    def test_check_dns(self) -> None:
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]
        with mock.patch.object(diagnostics.socket, "getaddrinfo", return_value=infos):
            status, detail, _ = diagnostics.check_dns("h")
        self.assertEqual(status, "pass")
        self.assertIn("1.1.1.1", detail)
        with mock.patch.object(diagnostics.socket, "getaddrinfo", side_effect=socket.gaierror("no")):
            self.assertEqual(diagnostics.check_dns("h")[0], "fail")

    def test_check_https(self) -> None:
        with mock.patch.object(diagnostics, "_https_trace", return_value={"ip": "9.9.9.9", "loc": "US"}):
            status, detail, _ = diagnostics.check_https()
        self.assertEqual(status, "pass")
        self.assertIn("9.9.9.9 (US)", detail)
        with mock.patch.object(diagnostics, "_https_trace", side_effect=ssl.SSLError("cert")):
            self.assertIn("TLS", diagnostics.check_https()[1])
        with mock.patch.object(diagnostics, "_https_trace", side_effect=OSError("down")):
            self.assertEqual(diagnostics.check_https()[0], "fail")

    def test_check_clock(self) -> None:
        now = datetime.now(timezone.utc)
        for skew, expected in ((0, "pass"), (60, "warn"), (-600, "fail")):
            with mock.patch.object(diagnostics, "_remote_date", return_value=now + timedelta(seconds=skew)):
                self.assertEqual(diagnostics.check_clock()[0], expected, skew)
        naive = (now - timedelta(seconds=120)).replace(tzinfo=None)
        with mock.patch.object(diagnostics, "_remote_date", return_value=naive):
            status, detail, _ = diagnostics.check_clock()
        self.assertEqual(status, "warn")
        self.assertIn("ahead", detail)
        with mock.patch.object(diagnostics, "_remote_date", side_effect=OSError("x")):
            self.assertEqual(diagnostics.check_clock()[0], "warn")

    def test_check_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(diagnostics.check_state_dir(Path(tmp) / "sub")[0], "pass")
            blocker = Path(tmp) / "file"
            blocker.write_text("x")
            status, _, hint = diagnostics.check_state_dir(blocker)
        self.assertEqual(status, "fail")
        self.assertIn("chown", hint)

    def _local(self, state, alive=False, listening=False):
        from us_proxy import server

        with mock.patch.object(server, "read_state", return_value=state), mock.patch.object(
            diagnostics, "_pid_alive", return_value=alive
        ), mock.patch.object(diagnostics, "_port_listening", return_value=listening):
            return diagnostics.check_local_proxy()

    def test_check_local_proxy(self) -> None:
        self.assertEqual(self._local({"pid": 5, "port": 9000}, True, True)[0], "pass")
        self.assertIn("not accepting", self._local({"pid": 5, "port": 9000}, True, False)[1])
        self.assertIn("stale", self._local({"pid": 5}, False)[1])
        self.assertIn("another program", self._local({}, False, True)[1])
        self.assertEqual(self._local({}, False, False)[0], "pass")
        # A corrupt port in the state file no longer crashes the check.
        self.assertEqual(self._local({"port": "junk", "pid": "x"})[0], "pass")

    def test_pid_alive(self) -> None:
        self.assertFalse(diagnostics._pid_alive(None))
        self.assertFalse(diagnostics._pid_alive(-1))
        self.assertTrue(diagnostics._pid_alive(os.getpid()))
        with mock.patch.object(diagnostics.os, "kill", side_effect=ProcessLookupError):
            self.assertFalse(diagnostics._pid_alive(123))
        with mock.patch.object(diagnostics.os, "kill", side_effect=PermissionError):
            self.assertTrue(diagnostics._pid_alive(123))

    def test_check_vpn_tunnel(self) -> None:
        with mock.patch.object(diagnostics, "_vpn_status", return_value={"running": False}):
            self.assertEqual(diagnostics.check_vpn_tunnel()[0], "pass")
        up = {"running": True, "hostname": "h", "tunnel_if": "utun5", "pid": 9, "firewall": False}
        with mock.patch.object(diagnostics, "_vpn_status", return_value=up):
            status, detail, _ = diagnostics.check_vpn_tunnel()
        self.assertEqual(status, "warn")
        self.assertIn("kill switch OFF", detail)

    def test_run_host_diagnostics_offline_skips_network_checks(self) -> None:
        specs = [
            diagnostics.CheckSpec(cid, cid, lambda: ("pass", "", ""))
            for cid in ("python", "dns", "https", "ipv6", "clock", "vpn")
        ]
        with mock.patch.object(diagnostics, "doctor_specs", return_value=specs):
            offline = diagnostics.run_host_diagnostics(offline=True)
            online = diagnostics.run_host_diagnostics()
        self.assertEqual([c["id"] for c in offline["checks"]], ["python", "vpn"])
        self.assertTrue(offline["offline"])
        self.assertEqual(len(online["checks"]), 6)
        self.assertNotIn("offline", online)

    def test_doctor_specs_ids_are_unique(self) -> None:
        ids = [spec.id for spec in diagnostics.doctor_specs()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(diagnostics.NETWORK_CHECK_IDS <= set(ids))


# ---------------------------------------------------------------------------
# diagnostics: gateway checks
# ---------------------------------------------------------------------------


class GatewayCheckTests(unittest.TestCase):
    def test_gateway_tun(self) -> None:
        with mock.patch.object(diagnostics, "_interface_present", return_value=True):
            self.assertEqual(diagnostics.check_gateway_tun({"running": True, "country": "US"})[0], "pass")
            self.assertEqual(diagnostics.check_gateway_tun({})[0], "warn")
        with mock.patch.object(diagnostics, "_interface_present", return_value=False):
            self.assertEqual(diagnostics.check_gateway_tun({"running": True})[0], "fail")
            self.assertIn("connecting", diagnostics.check_gateway_tun({"connecting": True})[1])
            self.assertIn("disconnected", diagnostics.check_gateway_tun({})[1])
            # The Home Server exit never uses tun0.
            home = {"running": True, "mode": "home", "country": "KH", "country_name": "Cambodia"}
            result = diagnostics.check_gateway_tun(home)
            self.assertEqual(result[0], "pass")
            self.assertIn("Home Server exit active (Cambodia)", result[1])

    def test_gateway_wg(self) -> None:
        with mock.patch.object(diagnostics, "_interface_present", return_value=False):
            self.assertEqual(diagnostics.check_gateway_wg({})[0], "fail")
        with mock.patch.object(diagnostics, "_interface_present", return_value=True):
            self.assertIn("peer connected", diagnostics.check_gateway_wg({"wg_peer_connected": True})[1])

    def test_gateway_firewall(self) -> None:
        ok = subprocess.CompletedProcess([], 0, stdout="-P FORWARD DROP\n", stderr="")
        missing = subprocess.CompletedProcess([], 1, stdout="", stderr="")
        with mock.patch.object(diagnostics, "_which", return_value=None):
            self.assertEqual(diagnostics.check_gateway_firewall({})[0], "warn")
        with mock.patch.object(diagnostics, "_which", return_value="/sbin/iptables"):
            with mock.patch.object(diagnostics, "_run", return_value=ok):
                self.assertEqual(diagnostics.check_gateway_firewall({})[0], "pass")
                self.assertEqual(diagnostics.check_gateway_firewall({"killswitch": False})[0], "warn")
            with mock.patch.object(diagnostics, "_run", return_value=missing):
                self.assertIn("missing", diagnostics.check_gateway_firewall({})[1])
            accept = subprocess.CompletedProcess([], 0, stdout="-P FORWARD ACCEPT\n", stderr="")
            with mock.patch.object(diagnostics, "_run", return_value=accept):
                self.assertIn("not DROP", diagnostics.check_gateway_firewall({})[1])

    def test_gateway_singbox(self) -> None:
        self.assertEqual(diagnostics.check_gateway_singbox(object(), {"tunnel_ready": True})[0], "pass")
        self.assertEqual(diagnostics.check_gateway_singbox(object(), {"tunnel_ready": False})[0], "warn")
        self.assertIn("no Quick Tunnel", diagnostics.check_gateway_singbox(object(), {})[1])

        def broken():
            raise RuntimeError("sing-box api down")

        gw = SimpleNamespace(tunnel_stats=broken)
        self.assertEqual(diagnostics.check_gateway_singbox(gw, {})[0], "warn")
        gw = SimpleNamespace(tunnel_stats=lambda: {"tunnel_ready": True})
        self.assertEqual(diagnostics.check_gateway_singbox(gw, {})[0], "pass")

    def test_gateway_status_never_raises(self) -> None:
        self.assertEqual(diagnostics._gateway_status(FakeGateway(RuntimeError("x"))), {})
        self.assertEqual(diagnostics._gateway_status(FakeGateway(["not", "dict"])), {})
        self.assertEqual(diagnostics._gateway_status(object()), {})
        legacy = SimpleNamespace(status=lambda: {"running": True})
        self.assertEqual(diagnostics._gateway_status(legacy), {"running": True})

    def test_run_gateway_diagnostics(self) -> None:
        passing = lambda *a, **k: ("pass", "", "")  # noqa: E731
        patches = [
            mock.patch.object(diagnostics, name, passing)
            for name in ("check_python", "check_openvpn", "check_wireguard", "check_singbox",
                         "check_dns", "check_https", "check_clock", "check_gateway_firewall")
        ]
        patches.append(mock.patch.object(diagnostics, "_interface_present", return_value=True))
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            gw = FakeGateway({"running": True, "tunnel_ready": True}, data_dir=tmp)
            seen = []
            report = diagnostics.run_gateway_diagnostics(gw, observer=lambda *a: seen.append(a[0]))
        ids = [c["id"] for c in report["checks"]]
        self.assertEqual(ids[4], "data_dir")
        self.assertTrue(report["ok"])
        self.assertEqual(seen, ids)
        self.assertEqual(gw.calls.count("status"), 1)  # cached across checks


# ---------------------------------------------------------------------------
# leaktest: DNS client
# ---------------------------------------------------------------------------


class DnsCodecTests(unittest.TestCase):
    def test_encode_name(self) -> None:
        self.assertEqual(leaktest.encode_name("a.bc."), b"\x01a\x02bc\x00")
        self.assertEqual(leaktest.encode_name("."), b"\x00")
        self.assertEqual(leaktest.encode_name("bücher.de"), b"\x0dxn--bcher-kva\x02de\x00")
        with self.assertRaises(leaktest.DnsError):
            leaktest.encode_name("a..b")
        with self.assertRaises(leaktest.DnsError):
            leaktest.encode_name("x" * 64 + ".com")
        with self.assertRaises(leaktest.DnsError):
            leaktest.encode_name(".".join(["abcdefghij"] * 30))

    def test_build_query(self) -> None:
        txid, packet = leaktest.build_query("a.b", leaktest.QTYPE_TXT, txid=0x1234)
        self.assertEqual(txid, 0x1234)
        self.assertEqual(struct.unpack("!HHHHHH", packet[:12]), (0x1234, 0x0100, 1, 0, 0, 0))
        self.assertTrue(packet.endswith(b"\x00\x00\x10\x00\x01"))
        self.assertLess(leaktest.build_query("a", 1)[0], 65536)

    def test_parse_all_record_types_with_compression(self) -> None:
        ptr = b"\xc0\x0c"  # points at the question name
        answers = [
            _rr(ptr, leaktest.QTYPE_A, bytes([93, 184, 216, 34])),
            _rr(ptr, leaktest.QTYPE_AAAA, bytes(15) + b"\x01"),
            _rr(ptr, leaktest.QTYPE_TXT, _txt("1.2.", "3.4")),
            _rr(ptr, leaktest.QTYPE_CNAME, b"\x03www" + ptr),
            _rr(ptr, 99, b"\xab\xcd"),
        ]
        resp = leaktest.parse_response(_response(7, answers), txid=7)
        self.assertEqual(resp.rcode, 0)
        self.assertFalse(resp.truncated)
        self.assertEqual(resp.values(leaktest.QTYPE_A), ["93.184.216.34"])
        self.assertEqual(resp.values(leaktest.QTYPE_AAAA), ["::1"])
        self.assertEqual(resp.values(leaktest.QTYPE_TXT), ["1.2.3.4"])
        self.assertEqual(resp.values(leaktest.QTYPE_CNAME), ["www.example.com"])
        self.assertEqual(resp.values(99), ["abcd"])
        self.assertEqual(resp.answers[0].name, "example.com")

    def test_parse_flags(self) -> None:
        resp = leaktest.parse_response(_response(1, [], flags=0x8383))
        self.assertTrue(resp.truncated)
        self.assertEqual(resp.rcode, 3)

    def test_parse_rejects_malformed(self) -> None:
        good = _response(5, [_rr(b"\xc0\x0c", 1, b"\x01\x02\x03\x04")])
        bad_cases = {
            "short": b"\x00" * 5,
            "txid": good,
            "query": _response(5, [], flags=0x0100),
            "truncated rdata": good[:-2],
            "truncated rr": good[: len(good) - 8],
            "loop": struct.pack("!HHHHHH", 5, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c",
            "label past end": struct.pack("!HHHHHH", 5, 0x8180, 1, 0, 0, 0) + b"\x10abc",
            "bad label type": struct.pack("!HHHHHH", 5, 0x8180, 1, 0, 0, 0) + b"\x40",
            "question": struct.pack("!HHHHHH", 5, 0x8180, 1, 0, 0, 0) + b"\x00\x00",
            "txt": _response(5, [_rr(b"\xc0\x0c", leaktest.QTYPE_TXT, b"\x09abc")]),
        }
        for label, data in bad_cases.items():
            with self.subTest(label), self.assertRaises(leaktest.DnsError):
                leaktest.parse_response(data, txid=6 if label == "txid" else 5)

    def test_system_nameservers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "resolv.conf"
            path.write_text(
                "# comment\nnameserver 10.0.0.1\nnameserver fe80::1%en0  # local\n"
                "nameserver bogus\nnameserver 10.0.0.1\nsearch lan\n"
            )
            self.assertEqual(leaktest.system_nameservers(path), ["10.0.0.1", "fe80::1"])
            self.assertEqual(leaktest.system_nameservers(Path(tmp) / "missing"), [])


class FakeSocket:
    """Stands in for ``socket.socket``; replies from a queue of packets."""

    def __init__(self, replies: List[bytes]) -> None:
        self.replies = list(replies)
        self.sent = b""

    def __call__(self, *args: Any) -> "FakeSocket":
        return self

    def __enter__(self) -> "FakeSocket":
        return self

    def __exit__(self, *exc: Any) -> None:
        return None

    def settimeout(self, value: float) -> None:
        pass

    def connect(self, addr: Any) -> None:
        self.addr = addr

    def send(self, data: bytes) -> int:
        self.sent += data
        return len(data)

    sendall = send

    def recv(self, size: int) -> bytes:
        if not self.replies:
            raise socket.timeout("timed out")
        data = self.replies.pop(0)
        if len(data) > size:
            self.replies.insert(0, data[size:])
            data = data[:size]
        return data


class DnsTransportTests(unittest.TestCase):
    def test_udp_skips_mismatched_txid(self) -> None:
        txid = 0x4242
        fake = FakeSocket([_response(1, []), _response(txid, [_rr(b"\xc0\x0c", 1, b"\x01\x01\x01\x01")])])
        with mock.patch.object(leaktest.socket, "socket", fake):
            resp = leaktest._query_udp("9.9.9.9", b"q", txid, 53, 1.0)
        self.assertEqual(resp.values(1), ["1.1.1.1"])
        self.assertEqual(fake.addr, ("9.9.9.9", 53))

    def test_tcp_reads_length_prefixed_reply(self) -> None:
        reply = _response(9, [])
        fake = FakeSocket([struct.pack("!H", len(reply)) + reply[:5], reply[5:]])
        with mock.patch.object(leaktest.socket, "socket", fake):
            resp = leaktest._query_tcp("::1", b"q", 9, 53, 1.0)
        self.assertEqual(resp.txid, 9)
        self.assertEqual(fake.sent[:2], b"\x00\x01")
        with mock.patch.object(leaktest.socket, "socket", FakeSocket([b"\x00"])):
            with self.assertRaises((leaktest.DnsError, OSError)):
                leaktest._query_tcp("::1", b"q", 9, 53, 1.0)

    def test_dns_query_paths(self) -> None:
        truncated = leaktest.DnsResponse(1, 0, True)
        full = leaktest.DnsResponse(1, 0, False, [leaktest.DnsRecord("n", 16, 1, "v")])
        with mock.patch.object(leaktest, "_query_udp", return_value=truncated), mock.patch.object(
            leaktest, "_query_tcp", return_value=full
        ) as tcp:
            self.assertEqual(leaktest.dns_query("1.1.1.1", "n", 16).values(16), ["v"])
            tcp.assert_called_once()
        with mock.patch.object(leaktest, "_query_udp", side_effect=socket.timeout()):
            with self.assertRaisesRegex(leaktest.DnsError, "did not answer"):
                leaktest.dns_query("1.1.1.1", "n", 16, timeout=0.1)
        with mock.patch.object(leaktest, "_query_udp", side_effect=OSError("unreachable")):
            with self.assertRaisesRegex(leaktest.DnsError, "unreachable"):
                leaktest.dns_query("1.1.1.1", "n", 16)
        with mock.patch.object(leaktest, "_query_udp", return_value=leaktest.DnsResponse(1, 2, False)):
            with self.assertRaisesRegex(leaktest.DnsError, "rcode 2"):
                leaktest.dns_query("1.1.1.1", "n", 16)
        with mock.patch.object(leaktest, "_query_udp", return_value=truncated), mock.patch.object(
            leaktest, "_query_tcp", side_effect=OSError("refused")
        ):
            with self.assertRaisesRegex(leaktest.DnsError, "tcp"):
                leaktest.dns_query("1.1.1.1", "n", 16)

    def test_resolver_egress(self) -> None:
        answer = leaktest.DnsResponse(
            1, 0, False,
            [
                leaktest.DnsRecord("n", 16, 1, "172.253.1.1"),
                leaktest.DnsRecord("n", 16, 1, "edns0-client-subnet 203.0.113.0/24"),
                leaktest.DnsRecord("n", 16, 1, "not-an-ip"),
            ],
        )

        def query(server, *a, **k):
            if server == "bad":
                raise leaktest.DnsError("bad: timeout")
            return answer

        with mock.patch.object(leaktest, "dns_query", side_effect=query), mock.patch.object(
            leaktest, "_os_resolve_whoami", return_value=["172.253.1.1", "23.0.0.1"]
        ):
            found = leaktest.resolver_egress(["bad", "8.8.8.8", "ignored"])
        self.assertEqual(found["resolvers"], ["172.253.1.1", "23.0.0.1"])
        self.assertEqual(found["ecs"], "203.0.113.0/24")
        self.assertEqual(found["errors"], ["bad: timeout"])
        with mock.patch.object(leaktest, "_os_resolve_whoami", side_effect=socket.gaierror("x")):
            found = leaktest.resolver_egress([], use_os_resolver=True)
        self.assertEqual(found["resolvers"], [])
        self.assertEqual(len(found["errors"]), 1)


# ---------------------------------------------------------------------------
# leaktest: probes and checks
# ---------------------------------------------------------------------------


class _FakeOpener:
    def __init__(self, body: bytes) -> None:
        self.body = body
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        return contextlib.closing(SimpleNamespace(read=lambda n: self.body[:n], close=lambda: None))


class LeakCheckTests(unittest.TestCase):
    def ctx(self, mode=leaktest.MODE_DIRECT, **kw) -> leaktest.LeakContext:
        return leaktest.LeakContext(country=kw.pop("country", "US"), mode=mode, **kw)

    def test_trace_parses_fields(self) -> None:
        opener = _FakeOpener(b"fl=1\nip=203.0.113.9\nloc=US\n")
        with mock.patch.object(leaktest, "_opener", return_value=opener):
            fields = leaktest.trace("https://x/trace", None, 1.0)
        self.assertEqual(fields["ip"], "203.0.113.9")
        self.assertEqual(opener.requests[0][1], 1.0)
        with mock.patch.object(leaktest, "_opener", return_value=_FakeOpener(b"loc=US")):
            with self.assertRaises(OSError):
                leaktest.trace("https://x/trace")

    def test_check_ipv4(self) -> None:
        with mock.patch.object(leaktest, "trace", return_value={"ip": "1.2.3.4", "loc": "us"}):
            self.assertEqual(leaktest.check_ipv4(self.ctx())[0], "pass")
        with mock.patch.object(leaktest, "trace", return_value={"ip": "1.2.3.4", "loc": "DE"}):
            status, detail, hint = leaktest.check_ipv4(self.ctx(leaktest.MODE_PROXY, proxy="http://p"))
        self.assertEqual(status, "fail")
        self.assertIn("pool refresh", hint)
        # Cloudflare reports Tor exits as T1, which is not a valid ISO code.
        with mock.patch.object(leaktest, "trace", return_value={"ip": "1.2.3.4", "loc": "T1"}):
            status, detail, _ = leaktest.check_ipv4(self.ctx())
        self.assertEqual(status, "fail")
        self.assertIn("Tor exit", detail)

    def test_check_ipv4_falls_back_to_geo(self) -> None:
        info = SimpleNamespace(ip="5.6.7.8", country_code="us", source="ipinfo")
        with mock.patch.object(leaktest, "trace", side_effect=OSError("blocked")), mock.patch.object(
            leaktest.geo, "get_geo", return_value=info
        ):
            status, detail, _ = leaktest.check_ipv4(self.ctx())
        self.assertEqual(status, "pass")
        self.assertIn("via ipinfo", detail)
        with mock.patch.object(leaktest, "trace", side_effect=OSError("a")), mock.patch.object(
            leaktest.geo, "get_geo", side_effect=OSError("b")
        ):
            self.assertEqual(leaktest.check_ipv4(self.ctx())[0], "warn")

    def test_check_ipv6(self) -> None:
        with mock.patch.object(leaktest, "trace", side_effect=OSError):
            self.assertEqual(leaktest.check_ipv6(self.ctx())[0], "pass")
            self.assertIn("proxy", leaktest.check_ipv6(self.ctx(leaktest.MODE_PROXY))[1])
        v6 = {"ip": "2001:db8::1", "loc": "US"}
        with mock.patch.object(leaktest, "trace", return_value=v6):
            self.assertEqual(leaktest.check_ipv6(self.ctx(leaktest.MODE_TUNNEL))[0], "fail")
            self.assertEqual(leaktest.check_ipv6(self.ctx(leaktest.MODE_GATEWAY))[0], "fail")
            self.assertEqual(leaktest.check_ipv6(self.ctx())[0], "pass")
            self.assertEqual(leaktest.check_ipv6(self.ctx(country="SG"))[0], "fail")

    def _dns(self, resolvers, codes, mode=leaktest.MODE_DIRECT, ecs=""):
        found = {"nameservers": [], "resolvers": resolvers, "ecs": ecs, "errors": ["e1"]}

        def geo_country(ip, timeout):
            code = codes.get(ip)
            if code is None:
                raise OSError("no geo")
            return code

        with mock.patch.object(leaktest, "resolver_egress", return_value=found), mock.patch.object(
            leaktest, "_geo_country", side_effect=geo_country
        ):
            return leaktest.check_dns(self.ctx(mode))

    def test_check_dns(self) -> None:
        self.assertIn("e1", self._dns([], {})[1])
        self.assertEqual(self._dns(["1.1.1.1"], {"1.1.1.1": "US"})[0], "pass")
        status, detail, _ = self._dns(["1.1.1.1"], {"1.1.1.1": "US"}, ecs="203.0.113.0/24")
        self.assertIn("forwards your subnet", detail)
        self.assertEqual(self._dns(["1.1.1.1"], {}), ("warn", "resolver egress 1.1.1.1 (?); could not geolocate every resolver", "Run it again in a minute."))
        self.assertEqual(self._dns(["8.8.8.8"], {"8.8.8.8": "DE"}, leaktest.MODE_PROXY)[0], "warn")
        status, _, hint = self._dns(["8.8.8.8"], {"8.8.8.8": "DE"}, leaktest.MODE_TUNNEL)
        self.assertEqual(status, "fail")
        self.assertIn("vpn stop", hint)
        self.assertIn("resolv.conf", self._dns(["8.8.8.8"], {"8.8.8.8": "DE"}, leaktest.MODE_GATEWAY)[2])
        self.assertIn("vpn start", self._dns(["8.8.8.8"], {"8.8.8.8": "DE"})[2])

    def test_check_webrtc(self) -> None:
        expect = {
            leaktest.MODE_PROXY: "warn",
            leaktest.MODE_TUNNEL: "pass",
            leaktest.MODE_GATEWAY: "pass",
            leaktest.MODE_GATEWAY_IDLE: "warn",
            leaktest.MODE_DIRECT: "warn",
        }
        for mode, status in expect.items():
            self.assertEqual(leaktest.check_webrtc(self.ctx(mode))[0], status, mode)
        self.assertEqual(leaktest.check_webrtc(self.ctx(leaktest.MODE_TUNNEL, killswitch=False))[0], "warn")

    def test_country_label(self) -> None:
        self.assertEqual(leaktest._country_label(""), "unknown")
        self.assertEqual(leaktest._country_label("XX"), "unknown")
        self.assertEqual(leaktest._country_label("US"), geo.country_name("US"))
        self.assertEqual(leaktest._country_label("Z9"), "Z9")

    def test_run_leaktest(self) -> None:
        with mock.patch.object(leaktest, "check_ipv4", return_value=("pass", "", "")), mock.patch.object(
            leaktest, "check_ipv6", return_value=("pass", "", "")
        ), mock.patch.object(leaktest, "check_dns", return_value=("fail", "leak", "fix")):
            report = leaktest.run_leaktest(self.ctx(leaktest.MODE_TUNNEL))
        self.assertEqual([c["id"] for c in report["checks"]], ["ipv4_egress", "ipv6_egress", "dns_leak", "webrtc"])
        self.assertFalse(report["ok"])


class LeakContextTests(unittest.TestCase):
    def _vpn(self, status):
        backend = mock.Mock()
        backend.return_value.status.return_value = status
        return mock.patch("us_proxy.vpn_backend.VpnBackend", backend)

    def test_resolve_context_proxy(self) -> None:
        from us_proxy import server

        with mock.patch.object(server, "read_state", return_value={"country": "sg"}):
            ctx = leaktest.resolve_context(proxy="http://127.0.0.1:8080")
        self.assertEqual((ctx.mode, ctx.country, ctx.proxy), ("proxy", "SG", "http://127.0.0.1:8080"))
        with mock.patch.object(server, "read_state", return_value={"country": "not a country"}):
            self.assertEqual(leaktest.resolve_context(proxy="http://p").country, "US")
        self.assertEqual(leaktest.resolve_context(proxy="http://p", country="jp").country, "JP")

    def test_resolve_context_tunnel_and_direct(self) -> None:
        with self._vpn({"running": True, "target_country": "de", "firewall": False}):
            ctx = leaktest.resolve_context()
        self.assertEqual((ctx.mode, ctx.country, ctx.killswitch), ("tunnel", "DE", False))
        with self._vpn({"running": False}):
            ctx = leaktest.resolve_context(country="SG")
        self.assertEqual((ctx.mode, ctx.country), ("direct", "SG"))
        with self._vpn({}), self.assertRaises(ValueError):
            leaktest.resolve_context(country="Atlantis")

    def test_gateway_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            resolv = Path(tmp) / "resolv.conf"
            resolv.write_text("nameserver 10.8.0.1\n")
            gw = FakeGateway({"running": True, "country": "jp", "killswitch": 1}, resolv_conf_path=resolv)
            ctx = leaktest.gateway_context(gw)
        self.assertEqual((ctx.mode, ctx.country, ctx.killswitch), ("gateway", "JP", True))
        self.assertEqual(ctx.nameservers, ["10.8.0.1"])
        idle = leaktest.gateway_context(FakeGateway({"country": "zz-bad"}))
        self.assertEqual((idle.mode, idle.country, idle.nameservers), ("gateway-idle", "US", None))
        self.assertEqual(leaktest.gateway_context(FakeGateway(RuntimeError("x")), "sg").country, "SG")
        self.assertEqual(leaktest.gateway_context(object()).mode, "gateway-idle")
        with self.assertRaises(ValueError):
            leaktest.gateway_context(FakeGateway({}), "Atlantis")


# ---------------------------------------------------------------------------
# metrics
# ---------------------------------------------------------------------------


class MetricsTests(unittest.TestCase):
    def test_format_value(self) -> None:
        self.assertEqual(metrics.format_value(3.0), "3")
        self.assertEqual(metrics.format_value(0.25), "0.25")
        self.assertEqual(metrics.format_value(float("nan")), "NaN")
        self.assertEqual(metrics.format_value(float("inf")), "+Inf")
        self.assertEqual(metrics.format_value(float("-inf")), "-Inf")
        self.assertEqual(metrics.format_value(True), "1")

    def test_counter_and_gauge(self) -> None:
        reg = metrics.Registry()
        c = metrics.Counter("t_total", "Help\\text\nnext.", registry=reg)
        c.inc()
        c.inc(2.5)
        for bad in (-1, float("nan")):
            with self.assertRaises(ValueError):
                c.inc(bad)
        g = metrics.Gauge("t_gauge", "G.", ["k"], registry=reg)
        g.labels(k='a"b\\c\nd').set(5)
        g.labels("x").inc(3)
        g.labels("x").dec()
        text = reg.expose()
        self.assertIn("# HELP t_total Help\\\\text\\nnext.\n# TYPE t_total counter\nt_total 3.5\n", text)
        self.assertIn('t_gauge{k="a\\"b\\\\c\\nd"} 5\n', text)
        self.assertIn('t_gauge{k="x"} 2\n', text)

    def test_unused_labelless_metric_reports_zero(self) -> None:
        reg = metrics.Registry()
        metrics.Counter("untouched_total", "U.", registry=reg)
        metrics.Gauge("labelled", "L.", ["a"], registry=reg)
        text = reg.expose()
        self.assertIn("\nuntouched_total 0\n", text)
        self.assertNotIn("labelled{", text)

    def test_validation(self) -> None:
        reg = metrics.Registry()
        metrics.Gauge("dup", "d", registry=reg)
        cases = [
            lambda: metrics.Gauge("dup", "d", registry=reg),
            lambda: metrics.Gauge("1bad", "d"),
            lambda: metrics.Gauge("ok", "d", ["__x"]),
            lambda: metrics.Gauge("ok", "d", ["a-b"]),
            lambda: metrics.Gauge("ok", "d", ["a", "a"]),
            lambda: metrics.Gauge("ok", "d").labels("x"),
            lambda: metrics.Gauge("ok", "d", ["a"]).set(1),
            lambda: metrics.Gauge("ok", "d", ["a"]).labels("x", a="y"),
            lambda: metrics.Gauge("ok", "d", ["a"]).labels(b="y"),
            lambda: metrics.Gauge("ok", "d", ["a"]).labels("x", "y"),
            lambda: metrics.Histogram("h", "d", ["le"]),
            lambda: metrics.Histogram("h", "d", buckets=(1, 1)),
        ]
        for index, case in enumerate(cases):
            with self.subTest(index), self.assertRaises(ValueError):
                case()

    def test_histogram(self) -> None:
        reg = metrics.Registry()
        h = metrics.Histogram("lat_seconds", "L.", ["op"], buckets=(0.5, 0.1), registry=reg)
        self.assertEqual(h.buckets, (0.1, 0.5, math.inf))
        child = h.labels(op="get")
        for value in (0.05, 0.3, 7, float("nan")):
            child.observe(value)
        text = reg.expose()
        self.assertIn('lat_seconds_bucket{op="get",le="0.1"} 1\n', text)
        self.assertIn('lat_seconds_bucket{op="get",le="0.5"} 2\n', text)
        self.assertIn('lat_seconds_bucket{op="get",le="+Inf"} 4\n', text)
        self.assertIn('lat_seconds_count{op="get"} 4\n', text)
        self.assertIn('lat_seconds_sum{op="get"} NaN\n', text)
        snap = h.snapshot()
        self.assertEqual(snap["samples"][0]["buckets"]["+Inf"], 4)
        json.dumps(snap, allow_nan=False)

    def test_snapshot_and_merge(self) -> None:
        a, b = metrics.Registry(), metrics.Registry()
        metrics.Gauge("x", "first", registry=a).set(float("inf"))
        metrics.Gauge("x", "second", registry=b).set(1)
        metrics.Gauge("y", "Y.", ["k"], registry=b).labels(k="v").set(0.5)
        merged = metrics.snapshot(a, b)
        self.assertEqual(merged["x"]["help"], "first")
        self.assertEqual(merged["x"]["samples"], [{"labels": {}, "value": "+Inf"}])
        self.assertEqual(merged["y"]["samples"], [{"labels": {"k": "v"}, "value": 0.5}])
        json.dumps(merged, allow_nan=False)

    def test_observe_check_feeds_registry(self) -> None:
        metrics.observe_check("unit_test_check", 0.07, "pass")
        self.assertIn(
            'usproxy_diagnostics_check_duration_seconds_count{check="unit_test_check",status="pass"}',
            metrics.REGISTRY.expose(),
        )

    def test_process_metrics(self) -> None:
        reg = metrics.process_metrics(now=1000.0, started=900.0)
        text = reg.expose()
        self.assertIn(f'version="{__version__}"', text)
        self.assertIn("usproxy_process_uptime_seconds 100\n", text)
        self.assertIn("usproxy_process_start_time_seconds 900\n", text)
        self.assertIsNotNone(reg.get("usproxy_process_threads"))

    def test_gateway_metrics_full_status(self) -> None:
        status = {
            "running": True, "connecting": False, "killswitch": True, "country": "US",
            "provider": "vpngate", "server": "relay1", "bytes_in": 100, "bytes_out": "200",
            "ping_ms": 50, "measured_ping_ms": None, "speed_mbps": 12.5, "connected_at": 900,
            "wg_ready": True, "wg_rx_bytes": 1, "wg_tx_bytes": 2, "wg_last_handshake": 950,
            "wg_peer_connected": 2, "tunnel_ready": False, "tunnel_total_conns": 3,
            "tunnel_active_conns": 1, "ts_running": False,
        }
        gw = FakeGateway(status)
        gw.wireguard_stats = mock.Mock(return_value={"wg_ready": False})
        gw.tunnel_stats = mock.Mock(return_value={})
        text = metrics.gateway_metrics(gw, now=1000).expose()
        gw.wireguard_stats.assert_not_called()  # status() already carried wg_* keys
        gw.tunnel_stats.assert_not_called()
        for line in (
            "usproxy_gateway_up 1",
            "usproxy_vpn_connected 1",
            'usproxy_vpn_info{country="US",provider="vpngate",server="relay1"} 1',
            "usproxy_vpn_transmit_bytes_total 200",
            'usproxy_vpn_latency_seconds{source="reported"} 0.05',
            "usproxy_vpn_speed_bits_per_second 12500000",
            "usproxy_vpn_uptime_seconds 100",
            "usproxy_wireguard_ready 1",
            'usproxy_peers_online{transport="wireguard"} 2',
            'usproxy_peers_online{transport="tunnel"} 1',
            "usproxy_tailscale_running 0",
        ):
            self.assertIn(line + "\n", text)
        self.assertNotIn('source="measured"', text)

    def test_gateway_metrics_fetches_missing_stats(self) -> None:
        gw = FakeGateway({"running": False})
        gw.wireguard_stats = mock.Mock(return_value={"wg_ready": True, "wg_rx_bytes": 5})
        gw.tunnel_stats = mock.Mock(return_value={"tunnel_ready": True})
        text = metrics.gateway_metrics(gw).expose()
        gw.wireguard_stats.assert_called_once()
        gw.tunnel_stats.assert_called_once()
        self.assertIn("usproxy_wireguard_receive_bytes_total 5\n", text)
        self.assertIn("usproxy_tunnel_ready 1\n", text)
        self.assertNotIn("usproxy_vpn_uptime_seconds", text)

    def test_gateway_metrics_broken_gateway(self) -> None:
        text = metrics.gateway_metrics(FakeGateway(RuntimeError("down"))).expose()
        self.assertIn("usproxy_gateway_up 0\n", text)
        self.assertNotIn("usproxy_vpn_info", text)
        self.assertIn("usproxy_gateway_up 0", metrics.gateway_metrics(object()).expose())


# ---------------------------------------------------------------------------
# log
# ---------------------------------------------------------------------------


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


class LogTests(unittest.TestCase):
    def setUp(self) -> None:
        logger = logging.getLogger(user_log.LOGGER_NAME)
        self._saved = (list(logger.handlers), logger.level, logger.propagate)

    def tearDown(self) -> None:
        logger = logging.getLogger(user_log.LOGGER_NAME)
        logger.handlers[:] = self._saved[0]
        logger.setLevel(self._saved[1])
        logger.propagate = self._saved[2]

    def test_resolve_level(self) -> None:
        self.assertEqual(user_log.resolve_level("DEBUG"), logging.DEBUG)
        self.assertEqual(user_log.resolve_level(None), logging.WARNING)
        self.assertEqual(user_log.resolve_level(None, verbose=1), logging.INFO)
        self.assertEqual(user_log.resolve_level(None, verbose=9), logging.DEBUG)
        self.assertEqual(user_log.resolve_level(None, quiet=9), logging.CRITICAL)
        self.assertEqual(user_log.resolve_level("error", verbose=2), logging.ERROR)
        with self.assertRaises(ValueError):
            user_log.resolve_level("loud")

    def test_color_enabled(self) -> None:
        tty, pipe = _Tty(), io.StringIO()
        self.assertTrue(user_log.color_enabled(tty, environ={}))
        self.assertFalse(user_log.color_enabled(pipe, environ={}))
        self.assertFalse(user_log.color_enabled(tty, no_color=True, environ={}))
        self.assertFalse(user_log.color_enabled(tty, environ={"NO_COLOR": "1"}))
        self.assertTrue(user_log.color_enabled(pipe, environ={"FORCE_COLOR": "1"}))
        self.assertFalse(user_log.color_enabled(tty, environ={"TERM": "dumb"}))
        broken = SimpleNamespace(isatty=mock.Mock(side_effect=ValueError("closed")))
        self.assertFalse(user_log.color_enabled(broken, environ={}))

    def test_colorize(self) -> None:
        self.assertEqual(user_log.colorize("x", "red"), "\033[31mx\033[0m")
        self.assertEqual(user_log.colorize("x", "red", enabled=False), "x")
        self.assertEqual(user_log.colorize("x", "nope"), "x")

    def _record(self, **kw) -> logging.LogRecord:
        record = logging.LogRecord("us_proxy.server", logging.WARNING, __file__, 1, "hi %s", ("you",), None)
        for key, value in kw.items():
            setattr(record, key, value)
        return record

    def test_text_formatter(self) -> None:
        self.assertEqual(user_log.TextFormatter().format(self._record()), "warning: server: hi you")
        self.assertIn("\033[33mwarning\033[0m", user_log.TextFormatter(color=True).format(self._record()))
        try:
            raise KeyError("boom")
        except KeyError:
            record = self._record(exc_info=sys.exc_info())
        self.assertIn("KeyError: 'boom'", user_log.TextFormatter().format(record))

    def test_json_formatter_keeps_core_keys(self) -> None:
        line = user_log.JsonFormatter().format(self._record(data={"msg": "spoof", "peer": "p1"}))
        payload = json.loads(line)
        self.assertEqual(payload["msg"], "hi you")
        self.assertEqual(payload["peer"], "p1")
        self.assertEqual(payload["level"], "warning")
        self.assertTrue(payload["ts"].endswith("Z"))

    def test_setup_logging(self) -> None:
        stream = io.StringIO()
        logger = user_log.setup_logging("info", "json", stream=stream)
        user_log.setup_logging("info", "json", stream=stream)
        flagged = [h for h in logger.handlers if getattr(h, user_log._HANDLER_FLAG, False)]
        self.assertEqual(len(flagged), 1)
        self.assertFalse(logger.propagate)
        logging.getLogger("us_proxy.test").info("hello")
        self.assertEqual(json.loads(stream.getvalue())["msg"], "hello")
        self.assertEqual(user_log.setup_logging(None, stream=stream).level, logging.WARNING)
        self.assertEqual(user_log.setup_logging(logging.DEBUG, stream=stream, color=False).level, logging.DEBUG)
        with self.assertRaises(ValueError):
            user_log.setup_logging("info", "xml", stream=stream)


# ---------------------------------------------------------------------------
# CLI: doctor / leaktest / metrics
# ---------------------------------------------------------------------------


class DoctorCommandTests(unittest.TestCase):
    def parse(self, *argv: str) -> argparse.Namespace:
        return cli.build_parser().parse_args(list(argv))

    def run_cmd(self, *argv: str):
        args = self.parse(*argv)
        return _capture(args.func, args)

    def test_registered(self) -> None:
        for command in ("doctor", "leaktest", "metrics"):
            self.assertTrue(callable(self.parse(command).func))
        self.assertTrue(self.parse("doctor", "--offline").offline)

    def test_doctor_json_exits_zero_even_on_failure(self) -> None:
        with mock.patch.object(diagnostics, "run_host_diagnostics", return_value=SAMPLE_REPORT) as run:
            code, out, _ = self.run_cmd("doctor", "--json", "--offline")
        run.assert_called_once_with(offline=True)
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertFalse(payload["ok"])
        for check in payload["checks"]:
            self.assertEqual(set(check), {"id", "label", "status", "detail", "hint"})

    def test_doctor_strict_and_human(self) -> None:
        with mock.patch.object(diagnostics, "run_host_diagnostics", return_value=SAMPLE_REPORT):
            code, out, _ = self.run_cmd("doctor", "--strict")
            self.assertEqual(code, 2)
            self.assertIn("us-proxy doctor", out)
            self.assertIn("[FAIL] DNS resolution", out)
            self.assertEqual(self.run_cmd("doctor")[0], 0)

    def test_doctor_through_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            diagnostics, "run_host_diagnostics", return_value=SAMPLE_REPORT
        ), mock.patch.dict(os.environ, {}, clear=False):
            saved = logging.getLogger(user_log.LOGGER_NAME).handlers[:]
            try:
                code, out, _ = _capture(cli.main, ["--config", str(Path(tmp) / "none.toml"), "doctor", "--json"])
            finally:
                logging.getLogger(user_log.LOGGER_NAME).handlers[:] = saved
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["checks"]), 3)

    def test_leaktest(self) -> None:
        ctx = leaktest.LeakContext(country="SG", proxy="http://p:1", mode="proxy")
        with mock.patch.object(leaktest, "resolve_context", return_value=ctx) as resolve, mock.patch.object(
            leaktest, "run_leaktest", return_value=dict(SAMPLE_REPORT)
        ):
            code, out, _ = self.run_cmd("leaktest", "--json", "-c", "sg", "--proxy", "http://p:1")
            resolve.assert_called_once_with(proxy="http://p:1", country="sg")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["context"], {"country": "SG", "mode": "proxy", "proxy": "http://p:1"})
            code, out, _ = self.run_cmd("leaktest", "--strict")
            self.assertEqual(code, 2)
            self.assertIn("expecting SG", out)

    def test_leaktest_bad_country(self) -> None:
        with mock.patch.object(leaktest, "resolve_context", side_effect=ValueError("Unknown country")):
            code, out, _ = self.run_cmd("leaktest", "--json", "-c", "zz9")
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out), {"ok": False, "error": "Unknown country"})
            code, out, err = self.run_cmd("leaktest", "-c", "zz9")
            self.assertEqual(code, 2)
            self.assertIn("Unknown country", err)

    def test_metrics_formats(self) -> None:
        code, out, _ = self.run_cmd("metrics")
        self.assertEqual(code, 0)
        self.assertIn("# TYPE usproxy_build_info gauge", out)
        self.assertIn("usproxy_metrics_scrapes_total", out)
        code, out, _ = self.run_cmd("metrics", "--format", "json")
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertIn("usproxy_process_uptime_seconds", payload["metrics"])
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.parse("metrics", "--format", "xml")

    def test_register_standalone(self) -> None:
        parser = argparse.ArgumentParser()
        doctor_cmd.register(parser.add_subparsers(dest="command"))
        self.assertTrue(parser.parse_args(["leaktest", "--json"]).json)


# ---------------------------------------------------------------------------
# web routes
# ---------------------------------------------------------------------------


class ObservabilityRouteTests(unittest.TestCase):
    def test_routes_registered(self) -> None:
        get_routes, post_routes = web_routes.load_routes(refresh=True)
        for path in ("/api/diagnostics", "/api/leaktest", "/api/metrics", "/api/version"):
            self.assertIs(get_routes[path], observability.GET_ROUTES[path])
        self.assertIs(post_routes["/api/leaktest"], observability._leaktest_post)
        self.assertEqual(set(observability.POST_ROUTES), {"/api/leaktest"})

    def test_version(self) -> None:
        payload = observability.GET_ROUTES["/api/version"](FakeRequest(), FakeGateway(), {})
        self.assertEqual(payload["version"], __version__)
        self.assertTrue(payload["ok"])
        self.assertRegex(payload["python"], r"^\d+\.\d+")

    def test_diagnostics(self) -> None:
        gw = FakeGateway()
        with mock.patch.object(diagnostics, "run_gateway_diagnostics", return_value=SAMPLE_REPORT) as run:
            payload = observability.GET_ROUTES["/api/diagnostics"](FakeRequest(), gw, {})
        self.assertIs(payload, SAMPLE_REPORT)
        self.assertIs(run.call_args.args[0], gw)
        self.assertIs(run.call_args.kwargs["observer"], metrics.observe_check)

    def test_leaktest_get_and_post(self) -> None:
        gw = FakeGateway({"running": True, "country": "US"})
        seen = []

        def fake_run(ctx, observer=None):
            seen.append(ctx)
            return {"ok": True, "checks": []}

        with mock.patch.object(leaktest, "run_leaktest", side_effect=fake_run):
            got = observability.GET_ROUTES["/api/leaktest"](FakeRequest(), gw, {"country": ["de"]})
            posted = observability.POST_ROUTES["/api/leaktest"](FakeRequest(), gw, {"country": "jp"})
            default = observability.POST_ROUTES["/api/leaktest"](FakeRequest(), gw, {})
            blank = observability.GET_ROUTES["/api/leaktest"](FakeRequest(), gw, {"country": ["  "]})
            with self.assertRaises(ValueError):
                observability.POST_ROUTES["/api/leaktest"](FakeRequest(), gw, {"country": 5})
            with self.assertRaises(ValueError):
                observability.GET_ROUTES["/api/leaktest"](FakeRequest(), gw, {"country": ["Atlantis"]})
        self.assertEqual(got["context"], {"country": "DE", "mode": "gateway"})
        self.assertEqual(posted["context"]["country"], "JP")
        self.assertEqual(default["context"]["country"], "US")
        self.assertEqual(blank["context"]["country"], "US")
        self.assertEqual([c.country for c in seen], ["DE", "JP", "US", "US"])

    def test_metrics_json(self) -> None:
        gw = FakeGateway({"running": True, "country": "US"})
        before = metrics.SCRAPES._default().get()
        payload = observability.GET_ROUTES["/api/metrics"](FakeRequest(), gw, {})
        self.assertTrue(payload["ok"])
        self.assertIn("usproxy_vpn_connected", payload["metrics"])
        self.assertIn("usproxy_build_info", payload["metrics"])
        self.assertEqual(metrics.SCRAPES._default().get(), before + 1)
        json.dumps(payload, allow_nan=False)

    def test_metrics_prometheus(self) -> None:
        request = FakeRequest()
        result = observability.GET_ROUTES["/api/metrics"](request, FakeGateway({"running": False}), {"format": ["Prometheus"]})
        self.assertIsNone(result)
        body, content_type = request.sent[0]
        self.assertEqual(content_type, "text/plain; version=0.0.4; charset=utf-8")
        text = body.decode("utf-8")
        self.assertIn("usproxy_vpn_connected 0\n", text)
        self.assertIn("# TYPE usproxy_metrics_scrapes_total counter", text)
        with self.assertRaises(ValueError):
            observability.GET_ROUTES["/api/metrics"](request, FakeGateway(), {"format": ["xml"]})


if __name__ == "__main__":
    unittest.main()
