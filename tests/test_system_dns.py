"""Hermetic tests for ``us_proxy.system_dns``.

No command ever runs: every call gets an explicit fake ``runner`` that records
its argv and replays a scripted result. One test also patches
``subprocess.run`` itself to prove the injection point is the only way out of
this module. Nothing here opens a socket or touches the network.
"""

from __future__ import annotations

import subprocess
import unittest
from unittest import mock

from us_proxy.system_dns import (
    DIG,
    DSCACHEUTIL,
    NETWORKSETUP,
    flush,
    get_resolvers,
    probe,
    resolves,
    set_resolvers,
)

SERVICE = "Wi-Fi"


def completed(stdout: str = "", returncode: int = 0):
    return subprocess.CompletedProcess([], returncode, stdout, "")


class FakeRunner:
    """Records ``(argv, kwargs)`` per call and replays queued responses."""

    def __init__(self, *responses):
        self.calls = []
        self.responses = list(responses)

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), dict(kwargs)))
        if not self.responses:
            raise AssertionError(f"unexpected extra call: {argv!r}")
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response

    @property
    def argv(self):
        return self.calls[0][0]

    @property
    def kwargs(self):
        return self.calls[0][1]


class GetResolversTests(unittest.TestCase):
    def test_exact_argv_and_kwargs(self):
        runner = FakeRunner(completed("1.1.1.1\n"))
        get_resolvers(SERVICE, runner=runner)
        self.assertEqual(runner.argv, [NETWORKSETUP, "-getdnsservers", SERVICE])
        self.assertEqual(
            runner.kwargs,
            {"capture_output": True, "text": True, "check": False, "timeout": 5.0},
        )

    def test_parses_ipv4_ipv6_and_drops_garbage(self):
        cases = [
            ("1.1.1.1\n9.9.9.9\n", ["1.1.1.1", "9.9.9.9"]),
            ("1.1.1.1\n2001:4860:4860::8888\n", ["1.1.1.1", "2001:4860:4860::8888"]),
            ("1.1.1.1\nnot-an-address\n\n 9.9.9.9 \n", ["1.1.1.1", "9.9.9.9"]),
        ]
        for stdout, expected in cases:
            with self.subTest(stdout=stdout):
                self.assertEqual(get_resolvers(SERVICE, runner=FakeRunner(completed(stdout))), expected)

    def test_sentinels_errors_and_exceptions_return_empty(self):
        cases = [
            completed("There aren't any DNS Servers set on Wi-Fi.\n"),
            completed("THERE AREN'T ANY DNS SERVERS SET ON WI-FI.\n1.1.1.1\n"),
            completed("Error: The parameters were not valid.\n", 4),
            completed(""),
            FileNotFoundError("no networksetup"),
            subprocess.TimeoutExpired("networksetup", 5.0),
            RuntimeError("boom"),
        ]
        for response in cases:
            with self.subTest(response=response):
                self.assertEqual(get_resolvers(SERVICE, runner=FakeRunner(response)), [])


class SetResolversTests(unittest.TestCase):
    def test_exact_argv_kwargs_and_iterables(self):
        runner = FakeRunner(completed())
        self.assertTrue(set_resolvers(SERVICE, ["1.1.1.1", "9.9.9.9"], runner=runner))
        self.assertEqual(
            runner.argv,
            [NETWORKSETUP, "-setdnsservers", SERVICE, "1.1.1.1", "9.9.9.9"],
        )
        self.assertEqual(
            runner.kwargs,
            {"capture_output": True, "text": True, "check": False, "timeout": 10.0},
        )

        tuple_runner = FakeRunner(completed())
        set_resolvers(SERVICE, ("1.1.1.1",), runner=tuple_runner)
        self.assertEqual(tuple_runner.argv, [NETWORKSETUP, "-setdnsservers", SERVICE, "1.1.1.1"])

        clear_runner = FakeRunner(completed())
        set_resolvers(SERVICE, [], runner=clear_runner)
        self.assertEqual(clear_runner.argv, [NETWORKSETUP, "-setdnsservers", SERVICE, "Empty"])

    def test_failures_return_false(self):
        for response in (
            completed("not authorized", 1),
            FileNotFoundError("no networksetup"),
            subprocess.TimeoutExpired("networksetup", 10.0),
            RuntimeError("boom"),
        ):
            with self.subTest(response=response):
                self.assertFalse(set_resolvers(SERVICE, ["1.1.1.1"], runner=FakeRunner(response)))


class FlushTests(unittest.TestCase):
    def test_exact_argv_and_kwargs(self):
        runner = FakeRunner(completed())
        self.assertTrue(flush(runner=runner))
        argv, kwargs = runner.calls[0]
        self.assertEqual(argv[:2], ["/bin/sh", "-c"])
        self.assertIn("/usr/bin/dscacheutil -flushcache", argv[2])
        self.assertIn("/usr/bin/killall -HUP mDNSResponder", argv[2])
        self.assertTrue(argv[2].rstrip().endswith("exit 0"))
        self.assertEqual(
            kwargs,
            {"capture_output": True, "text": True, "check": False, "timeout": 10.0},
        )
        self.assertTrue(flush(runner=FakeRunner(completed("", 1))))
        self.assertFalse(flush(runner=FakeRunner(RuntimeError("boom"))))


class ProbeTests(unittest.TestCase):
    def test_exact_argv_kwargs_and_default_name(self):
        runner = FakeRunner(completed("93.184.216.34\n"))
        self.assertIs(probe("1.1.1.1", runner=runner), True)
        self.assertEqual(
            runner.argv,
            [DIG, "+time=3", "+tries=1", "+short", "@1.1.1.1", "example.com"],
        )
        self.assertEqual(
            runner.kwargs,
            {"capture_output": True, "text": True, "check": False, "timeout": 6.0},
        )

    def test_verdicts_for_answers_failures_and_errors(self):
        cases = [
            (completed("93.184.216.34\n"), True),
            (completed("\n2606:2800:220:1:248:1893:25c8:1946\n"), True),
            (completed(""), False),
            (completed(";; connection timed out; no servers could be reached\n"), False),
            (FileNotFoundError("no dig"), None),
            (OSError("cannot execute"), None),
            (subprocess.TimeoutExpired("dig", 6.0), None),
        ]
        for response, expected in cases:
            with self.subTest(response=response):
                self.assertIs(probe("1.1.1.1", runner=FakeRunner(response)), expected)


class ResolvesTests(unittest.TestCase):
    def test_exact_argv_kwargs_and_default_name(self):
        runner = FakeRunner(completed("ip_address: 93.184.216.34\n"))
        self.assertTrue(resolves(runner=runner))
        self.assertEqual(
            runner.argv,
            [DSCACHEUTIL, "-q", "host", "-a", "name", "example.com"],
        )
        self.assertEqual(
            runner.kwargs,
            {"capture_output": True, "text": True, "check": False, "timeout": 8.0},
        )

    def test_parses_ip_address_and_rejects_failures(self):
        self.assertTrue(
            resolves(runner=FakeRunner(completed("name: example.com\nip_address: 93.184.216.34\n")))
        )
        # Includes regression guard: old ``-a name=<name>`` printed usage with rc 64.
        for response in (
            completed("name: example.com\nport: 0\n"),
            completed("ip_address: not-an-address\n"),
            completed(""),
            completed("ip_address: 93.184.216.34\n", 1),
            completed("Usage: dscacheutil -h\n", 64),
            subprocess.TimeoutExpired("dscacheutil", 8.0),
            RuntimeError("boom"),
        ):
            with self.subTest(response=response):
                self.assertFalse(resolves(runner=FakeRunner(response)))


class InjectionTests(unittest.TestCase):
    def test_patching_subprocess_run_reaches_the_call(self):
        fake = FakeRunner(completed("1.1.1.1\n"))
        with mock.patch("us_proxy.system_dns.subprocess.run", fake):
            self.assertEqual(get_resolvers(SERVICE, runner=subprocess.run), ["1.1.1.1"])
        self.assertEqual(fake.argv, [NETWORKSETUP, "-getdnsservers", SERVICE])


if __name__ == "__main__":
    unittest.main()
