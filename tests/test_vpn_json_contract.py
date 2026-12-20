"""The ``--json`` contract the macOS app decodes strictly.

Every ``vpn ... --json`` and ``doctor --json`` run must leave exactly one
JSON object on stdout, on every path: a backend failure, an unexpected
exception, Ctrl-C, the SIGTERM the app sends at its time budget, a lock that
stayed busy, a cancelled start, damaged state files.  Progress and warnings
belong on stderr, and for ``vpn`` commands the exit status follows ``ok``.

The backend is mocked (or a real one on a temporary state directory), so
nothing here starts a tunnel, prompts for a password or opens a socket.
"""

from __future__ import annotations

import io
import json
import os
import signal
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from us_proxy import cli, privileged_helper, vpn_backend, vpngate
from us_proxy.commands import doctor_cmd
from us_proxy.vpn_providers import VpnProviderError


def run_cli(argv):
    """``cli.main(argv)`` with stdout/stderr captured; SystemExit is a result."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


class ContractCase(unittest.TestCase):
    def assertSingleObject(self, stdout: str) -> dict:
        """stdout is one JSON object and nothing else (no prose, no second object)."""
        self.assertTrue(stdout.strip(), "stdout is empty: the app would show a decode error")
        decoder = json.JSONDecoder()
        text = stdout.strip()
        payload, end = decoder.raw_decode(text)
        self.assertIsInstance(payload, dict)
        self.assertEqual(text[end:].strip(), "", f"extra output after the object: {text[end:]!r}")
        self.assertIn("ok", payload)
        return payload

    def assertVpnContract(self, argv, code, stdout) -> dict:
        payload = self.assertSingleObject(stdout)
        self.assertEqual(code == 0, payload["ok"] is True, f"{argv}: exit {code} vs ok {payload['ok']}")
        if not payload["ok"]:
            self.assertTrue(payload.get("error"), "a failure says why")
        return payload

    def _darwin(self):
        patcher = mock.patch.object(cli.sys, "platform", "darwin")
        patcher.start()
        self.addCleanup(patcher.stop)


# ---------------------------------------------------------------------------
# vpn start / rotate / stop: every failure is still one object
# ---------------------------------------------------------------------------


class TestStartRotateStopFailures(ContractCase):
    def setUp(self) -> None:
        self._darwin()
        self.backend = mock.Mock()
        self.backend.read_state.return_value = {}
        self.backend.status.return_value = {"running": False, "pid": None, "servers": []}
        for target, value in (
            ("VpnBackend", mock.Mock(return_value=self.backend)),
            ("_stop_local_proxy", mock.Mock()),
        ):
            patcher = mock.patch.object(cli, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    FAILURES = (
        (vpn_backend.VpnBackendError("Administrator command failed: User canceled. (-128)"), None),
        (vpn_backend.VpnLockBusy("another us-proxy vpn command is still starting"), "busy"),
        (vpn_backend.VpnStartCancelled(vpn_backend.START_CANCELLED), "start_cancelled"),
        (vpngate.OpenVpnNotFoundError("OpenVPN binary not found"), "openvpn_not_found"),
        (VpnProviderError("all providers failed"), None),
        (vpngate.VpnGateError("VPNGate API unreachable"), None),
        (OSError(28, "No space left on device"), "internal_error"),
        (urllib.error.URLError("nodename nor servname provided"), "internal_error"),
        (KeyError("servers"), "internal_error"),
        (RuntimeError("boom"), "internal_error"),
    )

    def test_start_failures(self):
        for exc, error_code in self.FAILURES:
            with self.subTest(exc=type(exc).__name__):
                self.backend.start.side_effect = exc
                argv = ["vpn", "start", "--country", "JP", "--switch", "--json"]
                code, out, _err = run_cli(argv)
                payload = self.assertVpnContract(argv, code, out)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload.get("error_code"), error_code)

    def test_rotate_failures(self):
        for exc, error_code in self.FAILURES:
            with self.subTest(exc=type(exc).__name__):
                self.backend.rotate.side_effect = exc
                argv = ["vpn", "rotate", "--json"]
                code, out, _err = run_cli(argv)
                payload = self.assertVpnContract(argv, code, out)
                self.assertEqual(payload.get("error_code"), error_code)

    def test_stop_failures(self):
        for exc, error_code in self.FAILURES:
            if not isinstance(exc, vpn_backend.VpnBackendError):
                # A stop fetches nothing and needs no binary, so only backend
                # errors have their own handling; the rest are unexpected.
                error_code = "internal_error"
            with self.subTest(exc=type(exc).__name__):
                self.backend.stop.side_effect = exc
                argv = ["vpn", "stop", "--json"]
                code, out, _err = run_cli(argv)
                payload = self.assertVpnContract(argv, code, out)
                self.assertEqual(payload.get("error_code"), error_code)

    def test_ctrl_c_during_a_start_still_answers(self):
        self.backend.start.side_effect = KeyboardInterrupt
        argv = ["vpn", "start", "--json"]
        code, out, err = run_cli(argv)
        payload = self.assertVpnContract(argv, code, out)
        self.assertEqual(code, 130)
        self.assertEqual(payload["error_code"], "interrupted")
        self.assertIn("Interrupted", err)

    @unittest.skipUnless(
        threading.current_thread() is threading.main_thread(), "signals need the main thread"
    )
    def test_sigterm_at_the_apps_budget_still_answers_and_releases_cleanup(self):
        cleaned = []

        def slow_stop(*args, **kwargs):
            try:
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(5)  # the handler interrupts this
                return True
            finally:
                cleaned.append("finally ran")  # lock release, stop.requested clear

        self.backend.stop.side_effect = slow_stop
        before = signal.getsignal(signal.SIGTERM)
        started = time.monotonic()
        argv = ["vpn", "stop", "--json"]
        code, out, err = run_cli(argv)
        self.assertLess(time.monotonic() - started, 4.0)
        payload = self.assertVpnContract(argv, code, out)
        self.assertEqual(code, 143)
        self.assertEqual(payload["error_code"], "terminated")
        self.assertEqual(cleaned, ["finally ran"])
        self.assertIn("SIGTERM", err)
        self.assertIs(signal.getsignal(signal.SIGTERM), before, "the handler is restored")

    def test_stray_stdout_from_deep_inside_goes_to_stderr(self):
        def chatty_start(**kwargs):
            print("Probing 32 relays ...")  # a print() that forgot file=sys.stderr
            return {
                "started": True,
                "running": True,
                "pid": 4242,
                "egress": vpn_backend.EGRESS_US,
                "servers": [],
            }

        self.backend.start.side_effect = chatty_start
        argv = ["vpn", "start", "--json"]
        code, out, err = run_cli(argv)
        payload = self.assertVpnContract(argv, code, out)
        self.assertTrue(payload["ok"])
        self.assertIn("Probing 32 relays", err)

    def test_the_local_proxy_step_failing_still_answers(self):
        cli._stop_local_proxy.side_effect = PermissionError(1, "Operation not permitted")
        argv = ["vpn", "start", "--json"]
        code, out, _err = run_cli(argv)
        payload = self.assertVpnContract(argv, code, out)
        self.assertIn("Operation not permitted", payload["error"])
        self.backend.start.assert_not_called()

    def test_start_exit_status_follows_ok(self):
        results = (
            ({"started": True, "running": True, "pid": 1, "egress": "US", "servers": []}, True),
            ({"started": False, "running": False, "egress": "DOWN", "error": "no pid"}, False),
            (
                {
                    "started": False,
                    "running": True,
                    "already_running": True,
                    "error": "a tunnel to US is already running",
                    "error_code": vpn_backend.ERROR_OTHER_TUNNEL_RUNNING,
                },
                False,
            ),
            (
                {
                    "started": False,
                    "running": False,
                    "cancelled": True,
                    "error": vpn_backend.START_CANCELLED,
                    "error_code": vpn_backend.ERROR_START_CANCELLED,
                },
                False,
            ),
        )
        for result, ok in results:
            with self.subTest(result=result.get("error") or "ok"):
                self.backend.start.side_effect = None
                self.backend.start.return_value = result
                argv = ["vpn", "start", "--json"]
                code, out, _err = run_cli(argv)
                payload = self.assertVpnContract(argv, code, out)
                self.assertIs(payload["ok"], ok)

    def test_status_failures(self):
        for exc in (vpn_backend.VpnBackendError("x"), OSError("disk"), ValueError("bad")):
            with self.subTest(exc=type(exc).__name__):
                self.backend.status.side_effect = exc
                for argv in (["vpn", "status", "--json"], ["vpn", "status", "--no-egress", "--json"]):
                    code, out, _err = run_cli(argv)
                    self.assertVpnContract(argv, code, out)

    def test_a_stop_whose_status_embedding_fails_still_answers(self):
        self.backend.stop.return_value = True
        self.backend.status.side_effect = OSError("gone")
        argv = ["vpn", "stop", "--json"]
        code, out, _err = run_cli(argv)
        payload = self.assertVpnContract(argv, code, out)
        self.assertTrue(payload["ok"])
        self.assertNotIn("status", payload)


# ---------------------------------------------------------------------------
# list / countries / providers / speedtest / helper / doctor
# ---------------------------------------------------------------------------


NOT_INSTALLED = {
    "ok": True,
    "installed": False,
    "up_to_date": False,
    "version": "",
    "helper_path": privileged_helper.HELPER_PATH,
    "sudoers_path": privileged_helper.SUDOERS_PATH,
    "error": None,
}


class TestReadOnlyCommands(ContractCase):
    def setUp(self) -> None:
        self._darwin()
        # Never run the real ``sudo -n helper version`` from a test.
        patcher = mock.patch.object(privileged_helper, "helper_status", return_value=dict(NOT_INSTALLED))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_list_and_countries_when_the_network_is_down(self):
        down = urllib.error.URLError("nodename nor servname provided, or not known")
        cases = (
            (["vpn", "list", "--country", "JP", "--json"], "fetch_all_servers"),
            (["vpn", "list", "--country", "JP", "--probe", "--json"], "fetch_all_servers"),
            (["vpn", "countries", "--json"], "list_all_countries"),
            (["vpn", "countries", "--probe", "--json"], "fetch_all_servers"),
            (["vpn", "providers", "--json"], "list_providers"),
        )
        for argv, target in cases:
            with self.subTest(argv=" ".join(argv)):
                with mock.patch.object(cli, target, side_effect=down):
                    code, out, _err = run_cli(argv)
                self.assertVpnContract(argv, code, out)

    def test_list_when_every_provider_failed_is_a_failure(self):
        errors = {name: "timed out" for name in cli.PROVIDERS}
        with mock.patch.object(cli, "fetch_all_servers", return_value=([], errors)):
            argv = ["vpn", "list", "--json"]
            code, out, _err = run_cli(argv)
        payload = self.assertVpnContract(argv, code, out)
        self.assertFalse(payload["ok"])

    def test_speedtest_without_network(self):
        with mock.patch.object(vpn_backend.geo, "trace_lookup", side_effect=OSError("offline")):
            argv = ["vpn", "speedtest", "--json"]
            code, out, _err = run_cli(argv)
        payload = self.assertVpnContract(argv, code, out)
        self.assertFalse(payload["ok"])

    def test_helper_status_that_raises(self):
        with mock.patch.object(
            cli.privileged_helper, "helper_status", side_effect=subprocess.TimeoutExpired("sudo", 5)
        ):
            argv = ["vpn", "helper", "status", "--json"]
            code, out, _err = run_cli(argv)
        self.assertVpnContract(argv, code, out)

    def test_helper_install_cancelled_at_the_password_prompt(self):
        cancelled = SimpleNamespace(returncode=1, stdout="", stderr="execution error: User canceled. (-128)")
        with tempfile.TemporaryDirectory() as tmp:
            real_install = privileged_helper.install

            def install(**kwargs):
                return real_install(runner=lambda commands: cancelled, tmp_dir=tmp)

            with mock.patch.object(cli.privileged_helper, "install", side_effect=install):
                argv = ["vpn", "helper", "install", "--json"]
                code, out, _err = run_cli(argv)
            self.assertEqual(list(Path(tmp).iterdir()), [], "staged files are removed")
        payload = self.assertVpnContract(argv, code, out)
        self.assertIn("cancelled", payload["error"])
        for key in ("installed", "up_to_date", "helper_path", "sudoers_path"):
            self.assertIn(key, payload)

    def test_helper_install_when_the_staging_dir_cannot_be_written(self):
        def unwritable(path, text):
            raise PermissionError(13, "Permission denied", str(path))

        with mock.patch.object(privileged_helper, "_write_private_file", side_effect=unwritable):
            with self.assertRaises(privileged_helper.PrivilegedHelperError):
                privileged_helper.install(runner=lambda commands: None, tmp_dir="/nonexistent")
            argv = ["vpn", "helper", "install", "--json"]
            code, out, _err = run_cli(argv)
        payload = self.assertVpnContract(argv, code, out)
        self.assertIn("Could not stage the helper", payload["error"])

    def test_helper_install_whose_sudoers_step_fails_reports_the_real_state(self):
        """/etc/sudoers.d read-only: the binary landed, the rule did not."""
        failed = SimpleNamespace(
            returncode=1, stdout="", stderr="install: /etc/sudoers.d/us-proxy: Read-only file system"
        )
        half_installed = {
            "ok": True,
            "installed": True,
            "up_to_date": False,
            "version": "",
            "helper_path": privileged_helper.HELPER_PATH,
            "sudoers_path": privileged_helper.SUDOERS_PATH,
            "error": "sudo: a password is required",
        }
        with tempfile.TemporaryDirectory() as tmp:
            real_install = privileged_helper.install

            def install(**kwargs):
                return real_install(runner=lambda commands: failed, tmp_dir=tmp)

            with mock.patch.object(cli.privileged_helper, "install", side_effect=install), \
                    mock.patch.object(cli.privileged_helper, "helper_status", return_value=half_installed):
                argv = ["vpn", "helper", "install", "--json"]
                code, out, _err = run_cli(argv)
        payload = self.assertVpnContract(argv, code, out)
        self.assertIn("Read-only file system", payload["error"])
        self.assertTrue(payload["installed"])
        self.assertFalse(payload["up_to_date"])

    def test_doctor_json_is_one_object_and_survives_a_crash(self):
        report = {"ok": False, "checks": [{"id": "openvpn", "status": "fail", "detail": "missing"}]}
        with mock.patch.object(doctor_cmd.diagnostics, "run_host_diagnostics", return_value=report):
            code, out, _err = run_cli(["doctor", "--json"])
        self.assertEqual(code, 0, "doctor --json exits 0 with failing checks (documented)")
        self.assertEqual(self.assertSingleObject(out), report)
        with mock.patch.object(
            doctor_cmd.diagnostics, "run_host_diagnostics", side_effect=RuntimeError("probe crashed")
        ):
            code, out, err = run_cli(["doctor", "--json"])
        payload = self.assertSingleObject(out)
        self.assertFalse(payload["ok"])
        self.assertEqual(code, 1)
        self.assertIn("Traceback", err)

    def test_a_bad_profile_still_answers_in_json(self):
        with mock.patch.dict(os.environ, {"US_PROXY_PROFILE": "no-such-profile"}):
            argv = ["vpn", "status", "--no-egress", "--json"]
            code, out, _err = run_cli(argv)
        payload = self.assertVpnContract(argv, code, out)
        self.assertEqual(payload["error_code"], "config_error")
        self.assertEqual(code, 2)

    def test_invalid_arguments_still_answer_in_json(self):
        argv = ["vpn", "start", "--index", "not-a-number", "--json"]
        code, out, err = run_cli(argv)
        payload = self.assertVpnContract(argv, code, out)
        self.assertEqual(payload["error_code"], "invalid_arguments")
        self.assertIn("usage", err)

    def test_global_options_before_the_command_still_answer_in_json(self):
        # A global option's value ("no-such-profile", "warning") is not the
        # command: the answer must not depend on where the options are typed.
        cases = (
            (["--profile", "no-such-profile", "vpn", "status", "--no-egress", "--json"],
             "config_error"),
            (["vpn", "status", "--no-egress", "--json", "--profile", "no-such-profile"],
             "config_error"),
            (["--profile=no-such-profile", "vpn", "status", "--no-egress", "--json"],
             "config_error"),
            (["--log-level", "warning", "--profile", "no-such-profile", "-v", "vpn",
              "status", "--no-egress", "--json"], "config_error"),
            (["--profile", "work", "vpn", "start", "--index", "not-a-number", "--json"],
             "invalid_arguments"),
            (["vpn", "start", "--index", "not-a-number", "--json", "--profile", "work"],
             "invalid_arguments"),
            (["--config", "/nonexistent/x.toml", "doctor", "--bogus", "--json"],
             "invalid_arguments"),
        )
        for argv, error_code in cases:
            with self.subTest(argv=argv):
                code, out, _err = run_cli(argv)
                payload = self.assertVpnContract(argv, code, out)
                self.assertEqual(payload["error_code"], error_code)
                self.assertEqual(code, 2)

    def test_the_contract_is_decided_by_the_command_not_by_a_value(self):
        detect = cli._json_contract_argv
        parser = cli.build_parser()
        self.assertTrue(detect(["--profile", "work", "vpn", "status", "--json"], parser))
        self.assertTrue(detect(["--log-format", "json", "leaktest", "--json"], parser))
        # A value that happens to read "vpn" belongs to its option; the
        # command after it is not a contract command.
        self.assertFalse(detect(["--profile", "vpn", "status", "--json"], parser))
        self.assertFalse(detect(["vpn", "status"], parser), "no --json, no contract")
        self.assertFalse(detect(["start", "--json"], parser))
        # Without a parser the documented global options are still known.
        self.assertTrue(detect(["--config", "c.toml", "vpn", "list", "--json"]))

    def test_text_mode_and_vpn_watch_are_untouched(self):
        with mock.patch.object(cli.privileged_helper, "helper_status", return_value={
            "ok": True, "installed": False, "up_to_date": False, "version": "",
            "helper_path": "/h", "sudoers_path": "/s", "error": None,
        }):
            code, out, _err = run_cli(["vpn", "helper", "status"])
        self.assertEqual(code, 0)
        self.assertIn("NOT INSTALLED", out)


# ---------------------------------------------------------------------------
# a real backend on damaged state files
# ---------------------------------------------------------------------------


class TestDamagedStateFiles(ContractCase):
    def setUp(self) -> None:
        self._darwin()
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        backend = vpn_backend.VpnBackend(
            state_dir=self.dir,
            runner=lambda commands: SimpleNamespace(returncode=0, stdout="", stderr=""),
            geo_lookup=lambda **kw: None,
            openvpn="/opt/homebrew/sbin/openvpn",
        )
        patcher = mock.patch.object(cli, "VpnBackend", return_value=backend)
        patcher.start()
        self.addCleanup(patcher.stop)

    DAMAGE = {
        "vpn.state": (b"", b"{\"running\": tr", b"[1, 2]", b"\xff\xfe\x00garbage", b"null"),
        "sessions.json": (b"{", b"\xff\xfe", b"{\"sessions\": 5}"),
        "openvpn.pid": (b"", b"abc", b"\xff1234", b"-5"),
        "stop.requested": (b"{", b"\xff", b"{\"at\": \"soon\"}", b"[]"),
        "latency_cache.json": (b"{\"entries\": [{\"latency_ms\": Infinity}]}",),
    }

    def test_status_and_stop_answer_whatever_the_files_hold(self):
        for name, variants in self.DAMAGE.items():
            for content in variants:
                with self.subTest(file=name, content=content):
                    (self.dir / name).write_bytes(content)
                    for argv in (
                        ["vpn", "status", "--no-egress", "--json"],
                        ["vpn", "stop", "--json"],
                    ):
                        code, out, _err = run_cli(argv)
                        payload = self.assertVpnContract(argv, code, out)
                        # Not just "an answer": damaged files read as "no
                        # tunnel", they are not a crash the guard papered over.
                        self.assertTrue(payload["ok"], payload.get("error"))
                        self.assertFalse(payload.get("running", False))
                    # A stop replaces a damaged stop.requested with its own
                    # and removes it again, so it may already be gone.
                    (self.dir / name).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
