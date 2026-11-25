"""Hermetic tests for ``us_proxy.system_dns``.

No command ever runs: every call gets an explicit fake ``runner`` that records
its argv and replays a scripted result. One test also patches
``subprocess.run`` itself to prove the injection point is the only way out of
this module. Nothing here opens a socket or touches the network.
"""

from __future__ import annotations

import inspect
import subprocess
import unittest
from unittest import mock

from us_proxy import system_dns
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

    def test_two_addresses_are_both_returned_in_order(self):
        runner = FakeRunner(completed("1.1.1.1\n9.9.9.9\n"))
        self.assertEqual(get_resolvers(SERVICE, runner=runner), ["1.1.1.1", "9.9.9.9"])

    def test_ipv6_addresses_survive_because_restore_must_reproduce_them(self):
        runner = FakeRunner(completed("1.1.1.1\n2001:4860:4860::8888\n"))
        self.assertEqual(
            get_resolvers(SERVICE, runner=runner),
            ["1.1.1.1", "2001:4860:4860::8888"],
        )

    def test_unparseable_line_is_dropped(self):
        runner = FakeRunner(completed("1.1.1.1\nnot-an-address\n\n 9.9.9.9 \n"))
        self.assertEqual(get_resolvers(SERVICE, runner=runner), ["1.1.1.1", "9.9.9.9"])

    def test_not_configured_sentinel_returns_empty(self):
        runner = FakeRunner(
            completed("There aren't any DNS Servers set on Wi-Fi.\n")
        )
        self.assertEqual(get_resolvers(SERVICE, runner=runner), [])

    def test_sentinel_match_is_case_insensitive(self):
        runner = FakeRunner(
            completed("THERE AREN'T ANY DNS SERVERS SET ON WI-FI.\n1.1.1.1\n")
        )
        self.assertEqual(get_resolvers(SERVICE, runner=runner), [])

    def test_error_output_returns_empty(self):
        runner = FakeRunner(completed("Error: The parameters were not valid.\n", 4))
        self.assertEqual(get_resolvers(SERVICE, runner=runner), [])

    def test_empty_output_returns_empty(self):
        runner = FakeRunner(completed(""))
        self.assertEqual(get_resolvers(SERVICE, runner=runner), [])

    def test_os_error_is_swallowed(self):
        runner = FakeRunner(FileNotFoundError("no networksetup"))
        self.assertEqual(get_resolvers(SERVICE, runner=runner), [])

    def test_timeout_is_swallowed(self):
        runner = FakeRunner(subprocess.TimeoutExpired("networksetup", 5.0))
        self.assertEqual(get_resolvers(SERVICE, runner=runner), [])

    def test_unexpected_exception_is_swallowed(self):
        runner = FakeRunner(RuntimeError("boom"))
        self.assertEqual(get_resolvers(SERVICE, runner=runner), [])


class SetResolversTests(unittest.TestCase):
    def test_exact_argv_and_kwargs(self):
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

    def test_empty_servers_clears_with_the_literal_empty_argument(self):
        runner = FakeRunner(completed())
        set_resolvers(SERVICE, [], runner=runner)
        self.assertEqual(
            runner.argv, [NETWORKSETUP, "-setdnsservers", SERVICE, "Empty"]
        )
        self.assertEqual(runner.argv[-1], "Empty")
        self.assertNotEqual(runner.argv[-1], "")

    def test_tuple_servers_are_accepted(self):
        runner = FakeRunner(completed())
        set_resolvers(SERVICE, ("1.1.1.1",), runner=runner)
        self.assertEqual(
            runner.argv, [NETWORKSETUP, "-setdnsservers", SERVICE, "1.1.1.1"]
        )

    def test_non_zero_return_code_is_false(self):
        runner = FakeRunner(completed("not authorized", 1))
        self.assertFalse(set_resolvers(SERVICE, ["1.1.1.1"], runner=runner))

    def test_exceptions_are_swallowed_into_false(self):
        for error in (
            FileNotFoundError("no networksetup"),
            subprocess.TimeoutExpired("networksetup", 10.0),
            RuntimeError("boom"),
        ):
            with self.subTest(error=type(error).__name__):
                runner = FakeRunner(error)
                self.assertFalse(set_resolvers(SERVICE, ["1.1.1.1"], runner=runner))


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

    def test_return_code_is_ignored(self):
        runner = FakeRunner(completed("", 1))
        self.assertTrue(flush(runner=runner))

    def test_exceptions_are_swallowed_into_false(self):
        runner = FakeRunner(RuntimeError("boom"))
        self.assertFalse(flush(runner=runner))


class ProbeTests(unittest.TestCase):
    def test_exact_argv_and_kwargs(self):
        runner = FakeRunner(completed("93.184.216.34\n"))
        self.assertTrue(probe("1.1.1.1", "example.com", runner=runner))
        self.assertEqual(
            runner.argv,
            [DIG, "+time=3", "+tries=1", "+short", "@1.1.1.1", "example.com"],
        )
        self.assertEqual(
            runner.kwargs,
            {"capture_output": True, "text": True, "check": False, "timeout": 6.0},
        )

    def test_answer_containing_an_ipv4_address_is_true(self):
        runner = FakeRunner(completed("93.184.216.34\n"))
        self.assertIs(probe("1.1.1.1", runner=runner), True)

    def test_answer_containing_an_ipv6_address_is_true(self):
        runner = FakeRunner(completed("\n2606:2800:220:1:248:1893:25c8:1946\n"))
        self.assertIs(probe("1.1.1.1", runner=runner), True)

    def test_no_answer_is_false_not_none(self):
        runner = FakeRunner(completed(""))
        self.assertIs(probe("1.1.1.1", runner=runner), False)

    def test_garbage_answer_is_false(self):
        runner = FakeRunner(completed(";; connection timed out; no servers could be reached\n"))
        self.assertIs(probe("1.1.1.1", runner=runner), False)

    def test_missing_dig_is_none_not_false(self):
        runner = FakeRunner(FileNotFoundError("no dig"))
        self.assertIsNone(probe("1.1.1.1", runner=runner))

    def test_os_error_is_none(self):
        runner = FakeRunner(OSError("cannot execute"))
        self.assertIsNone(probe("1.1.1.1", runner=runner))

    def test_timeout_is_none_because_it_is_not_a_verdict(self):
        runner = FakeRunner(subprocess.TimeoutExpired("dig", 6.0))
        self.assertIsNone(probe("1.1.1.1", runner=runner))

    def test_default_name_is_example_com(self):
        runner = FakeRunner(completed("93.184.216.34\n"))
        probe("1.1.1.1", runner=runner)
        self.assertEqual(runner.argv[-1], "example.com")


class ResolvesTests(unittest.TestCase):
    def test_exact_argv_and_kwargs(self):
        runner = FakeRunner(completed("ip_address: 93.184.216.34\n"))
        self.assertTrue(resolves("example.com", runner=runner))
        self.assertEqual(
            runner.argv,
            [DSCACHEUTIL, "-q", "host", "-a", "name", "example.com"],
        )
        self.assertEqual(
            runner.kwargs,
            {"capture_output": True, "text": True, "check": False, "timeout": 8.0},
        )

    def test_requires_an_ip_address_field(self):
        runner = FakeRunner(completed("name: example.com\nip_address: 93.184.216.34\n"))
        self.assertTrue(resolves(runner=runner))

    def test_other_fields_alone_are_not_enough(self):
        runner = FakeRunner(completed("name: example.com\nport: 0\n"))
        self.assertFalse(resolves(runner=runner))

    def test_ip_address_field_with_junk_is_false(self):
        runner = FakeRunner(completed("ip_address: not-an-address\n"))
        self.assertFalse(resolves(runner=runner))

    def test_empty_output_is_false(self):
        runner = FakeRunner(completed(""))
        self.assertFalse(resolves(runner=runner))

    def test_non_zero_return_code_is_false(self):
        runner = FakeRunner(completed("ip_address: 93.184.216.34\n", 1))
        self.assertFalse(resolves(runner=runner))

    def test_timeout_is_false(self):
        runner = FakeRunner(subprocess.TimeoutExpired("dscacheutil", 8.0))
        self.assertFalse(resolves(runner=runner))

    def test_unexpected_exception_is_false(self):
        runner = FakeRunner(RuntimeError("boom"))
        self.assertFalse(resolves(runner=runner))

    def test_default_name_is_example_com(self):
        runner = FakeRunner(completed("ip_address: 93.184.216.34\n"))
        resolves(runner=runner)
        self.assertEqual(runner.argv[-1], "example.com")
        self.assertEqual(runner.argv[-2], "name")

    def test_usage_text_with_non_zero_exit_is_false(self):
        # The old ``-a name=<name>`` argv made dscacheutil print usage and exit
        # non-zero; that must never be read as a successful resolve.
        runner = FakeRunner(completed("Usage: dscacheutil -h\n", 64))
        self.assertFalse(resolves(runner=runner))


class InjectionTests(unittest.TestCase):
    def test_subprocess_run_is_the_documented_default(self):
        for function in (get_resolvers, set_resolvers, flush, probe, resolves):
            with self.subTest(function=function.__name__):
                parameter = inspect.signature(function).parameters["runner"]
                self.assertIs(parameter.default, subprocess.run)
                self.assertEqual(parameter.kind, inspect.Parameter.KEYWORD_ONLY)

    def test_patching_subprocess_run_reaches_the_call(self):
        fake = FakeRunner(completed("1.1.1.1\n"))
        with mock.patch("us_proxy.system_dns.subprocess.run", fake):
            self.assertEqual(get_resolvers(SERVICE, runner=subprocess.run), ["1.1.1.1"])
        self.assertEqual(fake.argv, [NETWORKSETUP, "-getdnsservers", SERVICE])

    def test_module_never_imports_socket(self):
        source = inspect.getsource(system_dns)
        self.assertNotIn("import socket", source)


if __name__ == "__main__":
    unittest.main()
