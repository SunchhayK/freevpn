"""Offline unit tests for the one-time macOS privileged helper and integration."""

from __future__ import annotations

import ast
import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from us_proxy import cli, firewall, geo, ovpn_sanitize, privileged_helper, vpn_backend


SAMPLE_CA = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----"
SAMPLE_CERT = "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----"
SAMPLE_KEY = "-----BEGIN RSA PRIVATE KEY-----\nKEY\n-----END RSA PRIVATE KEY-----"
SAMPLE_OVPN = (
    "client\ndev tun\nremote 1.2.3.4 1194 udp\n"
    f"<ca>\n{SAMPLE_CA}\n</ca>\n<cert>\n{SAMPLE_CERT}\n</cert>\n<key>\n{SAMPLE_KEY}\n</key>\n"
)


def _load_helper_module(script_text: str):
    ns = {"__name__": "us_proxy_helper_test"}
    exec(compile(script_text, "us-proxy-helper", "exec"), ns)
    return ns


class TestRenderedHelperScript(unittest.TestCase):
    def test_python39_ast_and_real_system_python_version_and_rejections(self):
        # v5: --script-security after --config, pushed-option guards re-asserted,
        # owner-only management socket.  v6: ``stop`` restores resolvers in the
        # same run and ``start`` polls for OpenVPN every 0.05 s.  An older
        # helper on disk must report a version mismatch so the user is asked
        # to reinstall.
        self.assertEqual(privileged_helper.HELPER_VERSION, "6")
        script = privileged_helper.render_helper_script()
        self.assertTrue(script.startswith("#!/usr/bin/python3 -I\n"))
        ast.parse(script)

        if not os.path.isfile("/usr/bin/python3"):
            self.skipTest("/usr/bin/python3 not available")

        with tempfile.TemporaryDirectory() as tmp:
            helper_file = Path(tmp) / "helper.py"
            helper_file.write_text(script, encoding="utf-8")

            # 1. version subcommand under /usr/bin/python3 -I (Python 3.9.6)
            ver = subprocess.run(
                ["/usr/bin/python3", "-I", str(helper_file), "version"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ver.returncode, 0, ver.stderr)
            self.assertEqual(
                ver.stdout.strip(), f"us-proxy-helper {privileged_helper.HELPER_VERSION}"
            )

            # 2-5. Run all rejection CLI cases in one /usr/bin/python3 -I process
            # to avoid paying 6 separate macOS system-python cold starts.
            cases = [
                ("bad_user:" + bad_user, ["killswitch-remove", "--state-dir", "/tmp/x", "--user", bad_user], None)
                for bad_user in ("root", "../evil", "bad;user")
            ]
            current_user = privileged_helper._current_user()
            if current_user and current_user != "root":
                state_dir = str(Path.home() / ".us-proxy" / "openvpn")
                cases.extend(
                    [
                        (
                            "traversal",
                            ["killswitch-remove", "--state-dir", "/tmp/outside", "--user", current_user],
                            ".us-proxy",
                        ),
                        (
                            "bad_if",
                            [
                                "killswitch-install",
                                "--state-dir", state_dir,
                                "--user", current_user,
                                "--tunnel-if", "en0",
                                "--relay", "1.1.1.1",
                            ],
                            "utun",
                        ),
                        (
                            "bad_relay",
                            [
                                "killswitch-install",
                                "--state-dir", state_dir,
                                "--user", current_user,
                                "--tunnel-if", "utun4",
                                "--relay", "evil.example.com",
                            ],
                            "IPv4",
                        ),
                    ]
                )

            driver = (
                "import contextlib, io, json, runpy, sys\n"
                "helper = sys.argv[1]\n"
                "cases = json.loads(sys.argv[2])\n"
                "out = []\n"
                "for argv in cases:\n"
                "    err = io.StringIO()\n"
                "    sys.argv = [helper] + argv\n"
                "    code = 0\n"
                "    try:\n"
                "        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):\n"
                "            runpy.run_path(helper, run_name='__main__')\n"
                "    except SystemExit as exc:\n"
                "        code = exc.code if isinstance(exc.code, int) else 1\n"
                "    out.append([code, err.getvalue()])\n"
                "print(json.dumps(out))\n"
            )
            batch = subprocess.run(
                [
                    "/usr/bin/python3", "-I", "-c", driver,
                    str(helper_file),
                    json.dumps([argv for _, argv, _ in cases]),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(batch.returncode, 0, batch.stderr)
            results = json.loads(batch.stdout)
            for (label, _argv, expected_err), (code, stderr) in zip(cases, results):
                with self.subTest(case=label):
                    self.assertNotEqual(code, 0)
                    if expected_err is not None:
                        self.assertIn(expected_err, stderr)

    def test_anchor_rules_match_firewall_byte_for_byte(self):
        ns = _load_helper_module(privileged_helper.render_helper_script())
        relays = ["1.1.1.1", "47.185.19.135"]
        expected = firewall.anchor_rules("utun4", relays)
        actual = ns["_anchor_rules"]("utun4", relays)
        self.assertEqual(actual, expected)

    def test_helper_sanitizer_and_symlink_and_pid_guards(self):
        ns = _load_helper_module(privileged_helper.render_helper_script())
        dirty = (
            "client\ndev tun\nremote 1.2.3.4 1194 udp\n"
            "script-security 2\nup /tmp/evil\ndown /tmp/evil\nplugin /tmp/evil.so\n"
            "ca /etc/passwd\ncert /etc/passwd\nkey /etc/passwd\n"
            "config /etc/passwd\npkcs12 /etc/passwd\ncrl-verify /etc/passwd\n"
            "dns-updown /tmp/evil\ndns-updown   disable\n"
            "key-direction 1\ncipher AES-256-GCM\n"
            f"<ca>\n{SAMPLE_CA}\n</ca>\n"
            f"<cert>\n{SAMPLE_CERT}\n</cert>\n"
            f"<key>\n{SAMPLE_KEY}\n</key>\n"
        )
        cleaned = ns["sanitize_ovpn_config"](dirty)
        cleaned_lines = cleaned.splitlines()
        for bad in (
            "script-security",
            "up /tmp/evil",
            "down /tmp/evil",
            "plugin",
            "key-direction",
            "/tmp/evil",
            "/etc/passwd",
            "config ",
            "pkcs12 ",
            "crl-verify ",
        ):
            self.assertNotIn(bad, cleaned)
        self.assertNotIn("down /tmp/evil", cleaned_lines)
        self.assertIn("cipher AES-256-GCM", cleaned)
        self.assertIn("dns-updown   disable", cleaned)
        self.assertIn("<ca>", cleaned)
        self.assertIn("<cert>", cleaned)
        self.assertIn("<key>", cleaned)

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "alice"
            us_dir = home / ".us-proxy" / "openvpn"
            us_dir.mkdir(parents=True)
            sym = us_dir / "profile.ovpn"
            sym.symlink_to("/etc/passwd")
            fake_pw = SimpleNamespace(pw_dir=str(home), pw_uid=501, pw_gid=20)
            with mock.patch.dict(ns["os"].__dict__, {"environ": {"SUDO_USER": "alice"}}):
                with mock.patch.object(ns["pwd"], "getpwnam", return_value=fake_pw):
                    with self.assertRaises(SystemExit):
                        ns["_validate_state_dir"](str(us_dir), "alice")

                    sym.unlink()
                    # Valid state dir succeeds
                    resolved, pw = ns["_validate_state_dir"](str(us_dir), "alice")
                    self.assertEqual(resolved, us_dir.resolve())
                    self.assertEqual(pw.pw_uid, 501)

                    # Non-openvpn PID kill is refused (bootouts first, then ps; never kill)
                    with mock.patch.object(
                        ns["subprocess"],
                        "run",
                        side_effect=lambda argv, **kw: SimpleNamespace(
                            returncode=0,
                            stdout="/usr/sbin/sshd\n" if argv[0] == "/bin/ps" else "",
                            stderr="",
                        ),
                    ) as run_mock:
                        with self.assertRaises(SystemExit):
                            ns["_cmd_stop"](
                                SimpleNamespace(
                                    state_dir=str(us_dir),
                                    user="alice",
                                    pid=9999,
                                    remove_firewall=False,
                                )
                            )
                    called_bins = [c.args[0][0] for c in run_mock.call_args_list]
                    self.assertEqual(
                        called_bins,
                        ["/bin/launchctl", "/bin/launchctl", "/bin/ps"],
                    )
                    self.assertEqual(
                        run_mock.call_args_list[0].args[0],
                        ["/bin/launchctl", "bootout", "system/com.usproxy.vpn"],
                    )
                    self.assertEqual(
                        run_mock.call_args_list[1].args[0],
                        ["/bin/launchctl", "bootout", "gui/501/com.usproxy.vpn"],
                    )

                    # _cmd_stop falls back to openvpn.pid when --pid is omitted
                    (us_dir / "openvpn.pid").write_text("4321\n", encoding="utf-8")
                    stop_calls = []

                    def fake_stop_run(argv, **kw):
                        stop_calls.append(list(argv))
                        if argv[0] == "/bin/ps":
                            return SimpleNamespace(returncode=0, stdout="/opt/homebrew/sbin/openvpn\n", stderr="")
                        if argv[:2] == ["/bin/kill", "-0"]:
                            return SimpleNamespace(returncode=1, stdout="", stderr="")
                        return SimpleNamespace(returncode=0, stdout="", stderr="")

                    with mock.patch.object(ns["subprocess"], "run", side_effect=fake_stop_run):
                        rc = ns["_cmd_stop"](
                            SimpleNamespace(
                                state_dir=str(us_dir),
                                user="alice",
                                pid=None,
                                remove_firewall=False,
                            )
                        )
                    self.assertEqual(rc, 0)
                    self.assertIn(["/bin/kill", "-TERM", "4321"], stop_calls)

    def test_pick_openvpn_accepts_homebrew_symlink_and_rejects_outside_prefixes(self):
        ns = _load_helper_module(privileged_helper.render_helper_script())
        with tempfile.TemporaryDirectory() as tmp:
            # _pick_openvpn() compares the fully resolved binary path against the
            # allowed prefixes. On macOS the temp dir lives under /var, which is a
            # symlink to /private/var, so build the fixture tree (and therefore the
            # prefixes) from the resolved temp path.
            root = Path(tmp).resolve()
            cellar_bin = root / "opt" / "homebrew" / "Cellar" / "openvpn" / "2.7.9" / "sbin" / "openvpn"
            cellar_bin.parent.mkdir(parents=True)
            cellar_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            cellar_bin.chmod(0o755)

            brew_link = root / "opt" / "homebrew" / "sbin" / "openvpn"
            brew_link.parent.mkdir(parents=True)
            brew_link.symlink_to(cellar_bin)

            outside_bin = root / "tmp" / "openvpn"
            outside_bin.parent.mkdir(parents=True)
            outside_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            outside_bin.chmod(0o755)
            bad_link = root / "usr" / "local" / "sbin" / "openvpn"
            bad_link.parent.mkdir(parents=True)
            bad_link.symlink_to(outside_bin)

            allowed_prefixes = (str(cellar_bin.parent) + "/",)
            with mock.patch.dict(
                ns,
                {
                    "OPENVPN_CANDIDATES": (str(brew_link),),
                    "OPENVPN_ALLOWED_PREFIXES": allowed_prefixes,
                },
            ):
                self.assertEqual(ns["_pick_openvpn"](), str(cellar_bin.resolve()))

            with mock.patch.dict(
                ns,
                {
                    "OPENVPN_CANDIDATES": (str(bad_link),),
                    "OPENVPN_ALLOWED_PREFIXES": allowed_prefixes,
                },
            ):
                with self.assertRaises(SystemExit):
                    ns["_pick_openvpn"]()

        # Real Homebrew OpenVPN symlink on macOS resolves cleanly when present
        if os.path.exists("/opt/homebrew/sbin/openvpn"):
            resolved = ns["_pick_openvpn"]()
            self.assertTrue(
                any(resolved.startswith(p) for p in ns["OPENVPN_ALLOWED_PREFIXES"])
            )
            self.assertEqual(Path(resolved).name, "openvpn")

    def test_cmd_start_daemons_directly_cleans_stale_and_fails_early(self):
        ns = _load_helper_module(privileged_helper.render_helper_script())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "alice"
            us_dir = home / ".us-proxy" / "openvpn"
            us_dir.mkdir(parents=True)
            (us_dir / "profile.ovpn").write_text(SAMPLE_OVPN, encoding="utf-8")
            (us_dir / "creds").write_text("vpn\nvpn\n", encoding="utf-8")
            stale_pid = us_dir / "openvpn.pid"
            stale_sock = us_dir / "manage.sock"
            stale_pid.write_text("9999\n", encoding="utf-8")
            stale_sock.write_text("stale\n", encoding="utf-8")
            log_file = us_dir / "openvpn.log"

            runtime_dir = root / "var_run"
            fake_pw = SimpleNamespace(pw_dir=str(home), pw_uid=501, pw_gid=20)
            seen_cmds = []
            spawn_kwargs = {}

            def fake_run(argv, **kwargs):
                seen_cmds.append(list(argv))
                if argv[0] == "/bin/kill" and argv[1] == "-0" and argv[2] == "9999":
                    # Stale PID 9999 alive on initial check, dead after SIGTERM
                    dead = any(c[:3] == ["/bin/kill", "-TERM", "9999"] for c in seen_cmds)
                    return SimpleNamespace(returncode=1 if dead else 0, stdout="", stderr="")
                if argv[0] == "/bin/ps":
                    return SimpleNamespace(returncode=0, stdout="/opt/homebrew/sbin/openvpn\n", stderr="")
                if Path(argv[0]).name == "openvpn":
                    spawn_kwargs.update(kwargs)
                    self.assertFalse(stale_pid.exists())
                    self.assertFalse(stale_sock.exists())
                    stale_pid.write_text("1234\n", encoding="utf-8")
                    stale_sock.write_text("", encoding="utf-8")
                    log_file.write_text("started\n", encoding="utf-8")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with mock.patch.dict(ns["os"].__dict__, {"environ": {"SUDO_USER": "alice"}}):
                with mock.patch.dict(
                    ns,
                    {
                        "RUNTIME_DIR": runtime_dir,
                        "_pick_openvpn": lambda: "/opt/homebrew/Cellar/openvpn/2.7.9/sbin/openvpn",
                    },
                ):
                    with mock.patch.object(ns["pwd"], "getpwnam", return_value=fake_pw):
                        with mock.patch.object(ns["subprocess"], "run", side_effect=fake_run):
                            with mock.patch.object(ns["os"], "chown"):
                                with mock.patch.object(ns["os"], "chmod") as chmod_mock:
                                    with mock.patch.object(ns["time"], "sleep"):
                                        rc = ns["_cmd_start"](
                                            SimpleNamespace(
                                                state_dir=str(us_dir),
                                                user="alice",
                                                auth=True,
                                            )
                                        )
            chmod_calls = list(chmod_mock.call_args_list)
            self.assertEqual(rc, 0)
            written_profile = (runtime_dir / "profile.ovpn").read_text(encoding="utf-8")
            self.assertNotIn("auth-user-pass", written_profile)
            self.assertTrue((runtime_dir / "creds").exists())

            # Legacy launchd bootouts ran; zero launchctl submit calls
            self.assertIn(["/bin/launchctl", "bootout", "system/com.usproxy.vpn"], seen_cmds)
            self.assertIn(["/bin/launchctl", "bootout", "gui/501/com.usproxy.vpn"], seen_cmds)
            self.assertFalse(any(c[:2] == ["/bin/launchctl", "submit"] for c in seen_cmds))
            # Stale live openvpn PID 9999 was stopped before unlinking
            self.assertIn(["/bin/kill", "-TERM", "9999"], seen_cmds)

            ovpn_cmd = next(c for c in seen_cmds if Path(c[0]).name == "openvpn")
            self.assertEqual(ovpn_cmd[1:3], ["--daemon", "us-proxy-vpn"])
            self.assertEqual(ovpn_cmd[ovpn_cmd.index("--script-security") + 1], "1")
            # Last option wins in OpenVPN: the clamp must FOLLOW --config so a
            # ``script-security 2`` inside the profile cannot override it.
            self.assertGreater(ovpn_cmd.index("--script-security"), ovpn_cmd.index("--config"))
            self.assertLess(ovpn_cmd.index("--log-append"), ovpn_cmd.index("--config"))
            # The pushed-option guards are re-asserted first in the runtime
            # profile even though SAMPLE_OVPN carries none of them.
            runtime_lines = written_profile.splitlines()
            hardening = list(ovpn_sanitize.HARDENING_DIRECTIVES)
            self.assertEqual(runtime_lines[: len(hardening)], hardening)
            self.assertEqual(runtime_lines.count("route-nopull"), 1)
            self.assertTrue(runtime_lines[-1].startswith("management "))
            # The management socket is handed back owner-only (the helper
            # works on the resolved state dir, so compare resolved paths).
            self.assertIn(
                (stale_sock.resolve(), 0o600),
                [(Path(c.args[0]).resolve(), c.args[1]) for c in chmod_calls],
            )
            self.assertIn("--auth-user-pass", ovpn_cmd)
            self.assertEqual(
                ovpn_cmd[ovpn_cmd.index("--auth-user-pass") + 1],
                str(runtime_dir / "creds"),
            )
            self.assertIn("--data-ciphers-fallback", ovpn_cmd)
            self.assertTrue(spawn_kwargs.get("close_fds"))
            self.assertTrue(spawn_kwargs.get("start_new_session"))
            self.assertEqual(spawn_kwargs.get("stdin"), ns["subprocess"].DEVNULL)
            self.assertEqual(spawn_kwargs.get("stdout"), ns["subprocess"].DEVNULL)

            # Non-zero openvpn exit fails immediately
            def fail_run(argv, **kwargs):
                if Path(argv[0]).name == "openvpn":
                    kwargs["stderr"].write(b"Options error: bad option\n")
                    return SimpleNamespace(returncode=1, stdout="", stderr="")
                return SimpleNamespace(returncode=1, stdout="", stderr="")

            with mock.patch.dict(ns["os"].__dict__, {"environ": {"SUDO_USER": "alice"}}):
                with mock.patch.dict(
                    ns,
                    {
                        "RUNTIME_DIR": runtime_dir,
                        "_pick_openvpn": lambda: "/opt/homebrew/Cellar/openvpn/2.7.9/sbin/openvpn",
                    },
                ):
                    with mock.patch.object(ns["pwd"], "getpwnam", return_value=fake_pw):
                        with mock.patch.object(ns["subprocess"], "run", side_effect=fail_run):
                            with mock.patch.object(ns["os"], "chown"):
                                with mock.patch.object(ns["time"], "sleep"):
                                    with self.assertRaises(SystemExit):
                                        ns["_cmd_start"](
                                            SimpleNamespace(
                                                state_dir=str(us_dir),
                                                user="alice",
                                                auth=False,
                                            )
                                        )

            # Daemonized process that dies before creating manage.sock fails early
            stale_sock.unlink(missing_ok=True)
            stale_pid.unlink(missing_ok=True)

            def die_early_run(argv, **kwargs):
                if Path(argv[0]).name == "openvpn":
                    stale_pid.write_text("4444\n", encoding="utf-8")
                    log_file.write_text("AUTH_FAILED\nExiting\n", encoding="utf-8")
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                if argv[:3] == ["/bin/kill", "-0", "4444"]:
                    return SimpleNamespace(returncode=1, stdout="", stderr="")
                return SimpleNamespace(returncode=1, stdout="", stderr="")

            with mock.patch.dict(ns["os"].__dict__, {"environ": {"SUDO_USER": "alice"}}):
                with mock.patch.dict(
                    ns,
                    {
                        "RUNTIME_DIR": runtime_dir,
                        "_pick_openvpn": lambda: "/opt/homebrew/Cellar/openvpn/2.7.9/sbin/openvpn",
                    },
                ):
                    with mock.patch.object(ns["pwd"], "getpwnam", return_value=fake_pw):
                        with mock.patch.object(ns["subprocess"], "run", side_effect=die_early_run):
                            with mock.patch.object(ns["os"], "chown"):
                                with mock.patch.object(ns["time"], "sleep"):
                                    with self.assertRaises(SystemExit):
                                        ns["_cmd_start"](
                                            SimpleNamespace(
                                                state_dir=str(us_dir),
                                                user="alice",
                                                auth=False,
                                            )
                                        )


class TestHelperStartIsQuick(unittest.TestCase):
    def test_start_polls_fast_and_bootouts_share_one_short_timeout(self):
        script = privileged_helper.render_helper_script()
        ns = _load_helper_module(script)
        self.assertEqual(ns["START_POLL_INTERVAL"], 0.05)
        self.assertEqual(ns["BOOTOUT_TIMEOUT"], 1.5)
        self.assertIn("time.sleep(START_POLL_INTERVAL)", script)
        self.assertNotIn("time.sleep(0.15)", script)

        seen = []

        def fake_run(argv, *, timeout=15.0):
            seen.append((list(argv), timeout))
            if argv[-1].startswith("system/"):
                raise subprocess.TimeoutExpired(argv, timeout)
            return subprocess.CompletedProcess(argv, 0, "", "")

        ns["_run"] = fake_run
        # A wedged bootout is abandoned after the short timeout, and the
        # other domain is still booted out.
        ns["_bootout_legacy_launchd"](501)
        self.assertEqual(
            seen,
            [
                (["/bin/launchctl", "bootout", "system/com.usproxy.vpn"], 1.5),
                (["/bin/launchctl", "bootout", "gui/501/com.usproxy.vpn"], 1.5),
            ],
        )


class TestHelperManagement(unittest.TestCase):
    def test_render_sudoers_rule_validation(self):
        self.assertEqual(
            privileged_helper.render_sudoers_rule("alice"),
            f"alice ALL=(root) NOPASSWD: {privileged_helper.HELPER_PATH}\n",
        )
        for bad in ("", "root", "alice bob", "alice\nALL", "../alice"):
            with self.subTest(bad=bad):
                with self.assertRaises(privileged_helper.PrivilegedHelperError):
                    privileged_helper.render_sudoers_rule(bad)

    def test_install_and_uninstall_commands_and_cleanup(self):
        recorded = []

        def fake_runner(commands):
            recorded.append(commands)
            # Temp files exist during privileged runner execution
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            expected_status = {
                "ok": True,
                "installed": True,
                "up_to_date": True,
                "version": privileged_helper.HELPER_VERSION,
                "helper_path": privileged_helper.HELPER_PATH,
                "sudoers_path": privileged_helper.SUDOERS_PATH,
                "error": None,
            }
            with mock.patch.object(
                privileged_helper, "helper_status", return_value=expected_status
            ):
                status = privileged_helper.install(
                    runner=fake_runner, username="alice", tmp_dir=tmp
                )
            self.assertEqual(status, expected_status)
            # Temp files cleaned up after install
            self.assertEqual(list(Path(tmp).iterdir()), [])

        cmds = recorded[0]
        visudo_idx = next(i for i, c in enumerate(cmds) if c[0] == privileged_helper.VISUDO)
        install_helper_idx = next(
            i
            for i, c in enumerate(cmds)
            if c[:7] == ["/usr/bin/install", "-o", "root", "-g", "wheel", "-m", "0755"]
            and c[-1] == privileged_helper.HELPER_PATH
        )
        install_sudoers_idx = next(
            i
            for i, c in enumerate(cmds)
            if c[:7] == ["/usr/bin/install", "-o", "root", "-g", "wheel", "-m", "0440"]
            and c[-1] == privileged_helper.SUDOERS_PATH
        )
        self.assertLess(visudo_idx, install_sudoers_idx)
        self.assertEqual(cmds[install_sudoers_idx][7], cmds[visudo_idx][2])
        self.assertGreaterEqual(install_helper_idx, 0)
        bootout_cmd = cmds[-1]
        self.assertEqual(bootout_cmd[:2], ["/bin/sh", "-c"])
        self.assertIn("/bin/launchctl bootout", bootout_cmd[2])
        self.assertIn(privileged_helper.LAUNCHD_LABEL, bootout_cmd[2])

        uninstalled = []
        with mock.patch.object(
            privileged_helper, "helper_status", return_value={"ok": True, "installed": False}
        ):
            privileged_helper.uninstall(runner=lambda c: uninstalled.append(c) or SimpleNamespace(returncode=0))
        self.assertEqual(
            uninstalled[0],
            [
                ["/bin/rm", "-f", privileged_helper.SUDOERS_PATH, privileged_helper.HELPER_PATH],
                ["/bin/rm", "-rf", privileged_helper.RUNTIME_DIR],
            ],
        )

    def test_helper_status_ownership_permissions_and_version_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            hp = Path(tmp) / "helper"
            hp.write_text("#!/usr/bin/python3 -I\n", encoding="utf-8")
            with mock.patch.object(privileged_helper.sys, "platform", "darwin"):
                # Non-root owner fails check
                with mock.patch.object(Path, "stat", return_value=SimpleNamespace(st_uid=501, st_mode=0o100755)):
                    st = privileged_helper.helper_status(helper_path=hp)
                    self.assertTrue(st["installed"])
                    self.assertFalse(st["up_to_date"])
                    self.assertIn("not owned by root", st["error"])

                # Group/world writable fails check
                with mock.patch.object(Path, "stat", return_value=SimpleNamespace(st_uid=0, st_mode=0o100777)):
                    st = privileged_helper.helper_status(helper_path=hp)
                    self.assertFalse(st["up_to_date"])
                    self.assertIn("permissions", st["error"])

                # Valid root-owned 0755 passes sudo -n version check
                with mock.patch.object(Path, "stat", return_value=SimpleNamespace(st_uid=0, st_mode=0o100755)):
                    st = privileged_helper.helper_status(
                        helper_path=hp,
                        runner=lambda *a, **kw: SimpleNamespace(
                            returncode=0,
                            stdout=f"us-proxy-helper {privileged_helper.HELPER_VERSION}\n",
                            stderr="",
                        ),
                    )
                    self.assertTrue(st["installed"])
                    self.assertTrue(st["up_to_date"])
                    self.assertEqual(st["version"], privileged_helper.HELPER_VERSION)


class TestHelperStopRestoresDns(unittest.TestCase):
    """``stop --dns-service`` restores the resolvers in the same root run."""

    SERVICES = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\nThunderbolt Bridge\n"

    def setUp(self):
        self.ns = _load_helper_module(privileged_helper.render_helper_script())
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name) / "alice"
        self.state_dir = home / ".us-proxy" / "openvpn"
        self.state_dir.mkdir(parents=True)
        fake_pw = SimpleNamespace(pw_dir=str(home), pw_uid=501, pw_gid=20)
        for patch in (
            mock.patch.dict(self.ns["os"].__dict__, {"environ": {"SUDO_USER": "alice"}}),
            mock.patch.object(self.ns["pwd"], "getpwnam", return_value=fake_pw),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.calls = []

    def _fake_run(self, alive_polls=0):
        polls = {"left": alive_polls}

        def run(argv, **kwargs):
            argv = list(argv)
            self.calls.append(argv)
            if argv[0] == "/bin/ps":
                return SimpleNamespace(returncode=0, stdout="/opt/homebrew/sbin/openvpn\n", stderr="")
            if argv[:2] == ["/bin/kill", "-0"]:
                if polls["left"] > 0:
                    polls["left"] -= 1
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                return SimpleNamespace(returncode=1, stdout="", stderr="")
            if argv[:2] == ["/usr/sbin/networksetup", "-listallnetworkservices"]:
                return SimpleNamespace(returncode=0, stdout=self.SERVICES, stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        return run

    def _main(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        argv = ["stop", "--state-dir", str(self.state_dir), "--user", "alice", "--pid", "4321", *extra]
        with mock.patch.object(self.ns["subprocess"], "run", side_effect=self._fake_run()):
            with redirect_stdout(out), mock.patch.object(self.ns["sys"], "stderr", err):
                code = self.ns["main"](argv)
        return code, out.getvalue(), err.getvalue()

    def test_stop_restores_dns_after_the_rules_and_flushes_once(self):
        code, out, _ = self._main(
            "--remove-firewall", "--dns-service", "Wi-Fi",
            "--dns-server", "192.168.1.1", "--dns-server", "fe80::1",
        )
        self.assertEqual(code, 0)
        self.assertEqual(out.split(), [privileged_helper.STOP_DNS_RESTORED])
        set_dns = ["/usr/sbin/networksetup", "-setdnsservers", "Wi-Fi", "192.168.1.1", "fe80::1"]
        self.assertIn(set_dns, self.calls)
        index = self.calls.index
        first_pfctl = next(i for i, c in enumerate(self.calls) if c[0] == "/sbin/pfctl")
        kill = index(["/bin/kill", "-TERM", "4321"])
        flushes = [i for i, c in enumerate(self.calls) if c[0] == "/usr/bin/dscacheutil"]
        self.assertLess(kill, first_pfctl)
        self.assertLess(first_pfctl, index(set_dns))
        self.assertEqual(len(flushes), 1, "one DNS flush per disconnect")
        self.assertLess(index(set_dns), flushes[0])

    def test_an_empty_server_list_clears_the_service_to_dhcp(self):
        code, out, _ = self._main("--dns-service", "Wi-Fi")
        self.assertEqual(code, 0)
        self.assertIn(["/usr/sbin/networksetup", "-setdnsservers", "Wi-Fi", "Empty"], self.calls)
        self.assertIn(privileged_helper.STOP_DNS_RESTORED, out)

    def test_a_bad_resolver_is_refused_before_anything_is_stopped(self):
        with self.assertRaises(SystemExit):
            self._main("--dns-service", "Wi-Fi", "--dns-server", "1.1.1.1; rm -rf /")
        self.assertEqual(self.calls, [])

    def test_an_unknown_service_still_stops_but_reports_no_restore(self):
        code, out, err = self._main("--dns-service", "Evil; Service")
        self.assertEqual(code, 0)
        self.assertNotIn(privileged_helper.STOP_DNS_RESTORED, out)
        self.assertIn("Unknown network service", err)
        self.assertIn(["/bin/kill", "-TERM", "4321"], self.calls)
        self.assertFalse(any(c[:2] == ["/usr/sbin/networksetup", "-setdnsservers"] for c in self.calls))

    def test_dns_set_keeps_its_old_behaviour(self):
        err = io.StringIO()
        with mock.patch.object(self.ns["subprocess"], "run", side_effect=self._fake_run()):
            with mock.patch.object(self.ns["sys"], "stderr", err):
                self.assertEqual(self.ns["main"](["dns-set", "--service", "Wi-Fi", "--server", "1.1.1.1"]), 0)
                with self.assertRaises(SystemExit):
                    self.ns["main"](["dns-set", "--service", "Nope", "--server", "1.1.1.1"])
        self.assertIn(["/usr/sbin/networksetup", "-setdnsservers", "Wi-Fi", "1.1.1.1"], self.calls)
        self.assertIn("Unknown network service", err.getvalue())

    def test_a_pid_that_ignores_sigterm_is_killed_after_one_and_a_half_seconds(self):
        clock = {"now": 0.0}
        fake_time = SimpleNamespace(
            monotonic=lambda: clock["now"],
            sleep=lambda seconds: clock.__setitem__("now", clock["now"] + seconds),
        )
        with mock.patch.dict(self.ns, {"time": fake_time}):
            with mock.patch.object(self.ns["subprocess"], "run", side_effect=self._fake_run(alive_polls=10_000)):
                self.ns["_stop_verified_pid"](4321)
        kill9 = self.calls.index(["/bin/kill", "-9", "4321"])
        polls_before = sum(1 for c in self.calls[:kill9] if c[:2] == ["/bin/kill", "-0"])
        # 0.05 s polls for 1.5 s, then a short wait for the SIGKILL to land.
        self.assertGreaterEqual(polls_before, 25)
        self.assertLessEqual(polls_before, 35)
        self.assertLessEqual(clock["now"], 1.5 + 0.3 + 0.2)

    def test_rendered_helper_advertises_the_option(self):
        script = privileged_helper.render_helper_script()
        self.assertIn(privileged_helper.STOP_DNS_FEATURE, script)
        with tempfile.TemporaryDirectory() as tmp:
            new = Path(tmp) / "new"
            new.write_text(script, encoding="utf-8")
            old = Path(tmp) / "old"
            old.write_text(script.replace(privileged_helper.STOP_DNS_FEATURE, "x"), encoding="utf-8")
            self.assertTrue(privileged_helper.supports_stop_dns(new))
            self.assertFalse(privileged_helper.supports_stop_dns(old))
            self.assertFalse(privileged_helper.supports_stop_dns(Path(tmp) / "missing"))

    def test_run_stop_passes_the_dns_options(self):
        runner = mock.Mock(return_value=SimpleNamespace(returncode=0, stdout="dns-restored\n", stderr=""))
        out = privileged_helper.run_stop(
            "/Users/alice/.us-proxy/openvpn", "alice", pid=42, remove_firewall=True,
            dns_service="Wi-Fi", dns_servers=["192.168.1.1"], runner=runner,
        )
        self.assertEqual(out, "dns-restored\n")
        argv = runner.call_args.args[0]
        self.assertEqual(
            argv,
            [
                privileged_helper.SUDO, "-n", privileged_helper.HELPER_PATH,
                "stop", "--state-dir", "/Users/alice/.us-proxy/openvpn", "--user", "alice",
                "--pid", "42", "--remove-firewall",
                "--dns-service", "Wi-Fi", "--dns-server", "192.168.1.1",
            ],
        )
        plain = mock.Mock(return_value=SimpleNamespace(returncode=0, stdout="", stderr=""))
        privileged_helper.run_stop("/x", "alice", runner=plain)
        self.assertNotIn("--dns-service", plain.call_args.args[0])

    def test_an_older_helper_rejects_the_option_before_doing_anything(self):
        script = privileged_helper.render_helper_script()
        old = script.replace(
            '    p_stop.add_argument("--dns-service", default=None)\n'
            '    p_stop.add_argument("--dns-server", action="append", default=[])\n',
            "",
        )
        self.assertNotEqual(old, script)
        ns = _load_helper_module(old)
        err = io.StringIO()
        with mock.patch.object(ns["subprocess"], "run") as run:
            with mock.patch.object(ns["sys"], "stderr", err):
                with self.assertRaises(SystemExit):
                    ns["main"](["stop", "--state-dir", "/x", "--user", "alice", "--dns-service", "Wi-Fi"])
        run.assert_not_called()
        self.assertTrue(privileged_helper.unsupported_option(RuntimeError(err.getvalue())))


class TestBackendHelperStopDns(unittest.TestCase):
    """The backend's helper stop: one run when the helper supports it."""

    STATE = {
        "running": True, "pid": 4242, "firewall": True, "dns": "1.1.1.1",
        "service": "Wi-Fi", "dns_previous": ["192.168.1.1"], "tunnel_if": "utun4",
    }

    def _backend(self, tmp):
        osascript_mock = mock.Mock(side_effect=AssertionError("osascript must not run"))
        patches = [
            mock.patch.object(vpn_backend, "osascript_runner", osascript_mock),
            mock.patch.object(vpn_backend.sys, "platform", "darwin"),
            mock.patch.object(vpn_backend, "_pid_alive", return_value=True),
            mock.patch.object(vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        backend = vpn_backend.VpnBackend(state_dir=tmp, runner=osascript_mock, use_helper=True)
        backend.pid_file.write_text("4242\n")
        backend.write_state(dict(self.STATE))
        return backend

    def _stop(self, backend, *, supported, run_stop):
        with mock.patch.object(privileged_helper, "supports_stop_dns", return_value=supported), \
                mock.patch.object(privileged_helper, "run_stop", side_effect=run_stop) as h_stop, \
                mock.patch.object(privileged_helper, "run_dns_set", return_value=True) as h_dns, \
                mock.patch.object(backend, "_stop_via_socket", return_value=True), \
                mock.patch.object(backend, "_wait_for_exit", return_value=True):
            self.assertTrue(backend.stop())
        return h_stop, h_dns

    def test_a_current_helper_stops_and_restores_dns_in_one_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._backend(tmp)
            h_stop, h_dns = self._stop(backend, supported=True, run_stop=lambda *a, **kw: "dns-restored\n")
            state = backend.read_state()
        h_stop.assert_called_once()
        self.assertEqual(h_stop.call_args.kwargs["dns_service"], "Wi-Fi")
        self.assertEqual(h_stop.call_args.kwargs["dns_servers"], ["192.168.1.1"])
        self.assertTrue(h_stop.call_args.kwargs["remove_firewall"])
        h_dns.assert_not_called()
        self.assertFalse(state["running"])
        self.assertNotIn("dns", state)

    def test_an_older_helper_falls_back_to_the_plain_stop_and_dns_set(self):
        calls = []

        def run_stop(*args, **kwargs):
            calls.append(kwargs)
            if "dns_service" in kwargs:
                raise privileged_helper.PrivilegedHelperError(
                    "us-proxy-helper: error: unrecognized arguments: --dns-service Wi-Fi"
                )
            return ""

        with tempfile.TemporaryDirectory() as tmp:
            backend = self._backend(tmp)
            _, h_dns = self._stop(backend, supported=True, run_stop=run_stop)
        self.assertEqual(len(calls), 2)
        self.assertNotIn("dns_service", calls[1])
        self.assertTrue(calls[1]["remove_firewall"])
        h_dns.assert_called_once_with("Wi-Fi", ["192.168.1.1"])

    def test_a_helper_without_the_feature_is_not_sent_the_option(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._backend(tmp)
            h_stop, h_dns = self._stop(backend, supported=False, run_stop=lambda *a, **kw: "")
        h_stop.assert_called_once()
        self.assertNotIn("dns_service", h_stop.call_args.kwargs)
        h_dns.assert_called_once_with("Wi-Fi", ["192.168.1.1"])

    def test_a_real_helper_failure_is_not_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._backend(tmp)
            with self.assertRaises(vpn_backend.VpnBackendError):
                self._stop(
                    backend,
                    supported=True,
                    run_stop=mock.Mock(side_effect=privileged_helper.PrivilegedHelperError("sudo: a password is required")),
                )
            state = backend.read_state()
        # Nothing was recorded as stopped: the next stop retries the teardown.
        self.assertTrue(state["firewall"])


class TestVpnBackendHelperIntegration(unittest.TestCase):
    def test_backend_uses_helper_for_start_dns_killswitch_and_stop_without_osascript(self):
        with tempfile.TemporaryDirectory() as tmp:
            osascript_mock = mock.Mock(side_effect=AssertionError("osascript must not run"))
            server = SimpleNamespace(
                hostname="us1.example", ip="1.2.3.4", port=1194, proto="udp",
                config=SAMPLE_OVPN, ping=10, speed_mbps=5.0,
            )
            with mock.patch.object(vpn_backend, "osascript_runner", osascript_mock):
                with mock.patch.object(vpn_backend.sys, "platform", "darwin"):
                    backend = vpn_backend.VpnBackend(
                        state_dir=tmp,
                        runner=osascript_mock,
                        geo_lookup=lambda **kw: geo.GeoInfo(
                            ip="1.2.3.4", country="United States", country_code="US", city="NYC"
                        ),
                        openvpn="/opt/homebrew/sbin/openvpn",
                        use_helper=True,
                    )
                    with mock.patch.object(
                        privileged_helper,
                        "run_start",
                        side_effect=lambda *a, **kw: backend.pid_file.write_text("5151\n") or "",
                    ) as h_start:
                        with mock.patch.object(
                            privileged_helper, "run_dns_set", return_value=True
                        ) as h_dns:
                            with mock.patch.object(
                                privileged_helper, "run_killswitch_install", return_value="14\n"
                            ) as h_ks_in:
                                with mock.patch.object(
                                    vpn_backend.system_proxy, "get_active_service", return_value="Wi-Fi"
                                ):
                                    with mock.patch.object(
                                        vpn_backend.system_dns, "get_resolvers", return_value=["192.168.1.1"]
                                    ):
                                        with mock.patch.object(
                                            vpn_backend.system_dns, "probe", return_value=True
                                        ):
                                            with mock.patch.object(
                                                vpn_backend.system_dns, "resolves", return_value=True
                                            ):
                                                with mock.patch.object(
                                                    backend, "_tunnel_interface", return_value="utun4"
                                                ):
                                                    with mock.patch.object(
                                                        vpn_backend, "_pid_alive", return_value=True
                                                    ):
                                                        res = backend.start(
                                                            servers=[server],
                                                            timeout=0.05,
                                                            poll_interval=0.0,
                                                        )
                    self.assertTrue(res["running"])
                    self.assertTrue(res["firewall"])
                    self.assertEqual(res["dns"], "1.1.1.1")
                    h_start.assert_called_once()
                    h_dns.assert_called_once_with("Wi-Fi", ["1.1.1.1"])
                    h_ks_in.assert_called_once()
                    osascript_mock.assert_not_called()

                    with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                        with mock.patch.object(
                            vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"
                        ):
                            st = backend.status(check_egress=False)
                    self.assertTrue(st["helper_installed"])

                    with mock.patch.object(
                        privileged_helper, "run_stop", return_value=""
                    ) as h_stop:
                        with mock.patch.object(
                            privileged_helper, "run_dns_set", return_value=True
                        ) as h_dns_restore:
                            with mock.patch.object(backend, "_stop_via_socket", return_value=True):
                                with mock.patch.object(backend, "_wait_for_exit", return_value=True):
                                    stopped = backend.stop()
                    self.assertTrue(stopped)
                    h_stop.assert_called_once()
                    self.assertTrue(h_stop.call_args.kwargs["remove_firewall"])
                    h_dns_restore.assert_called_once_with("Wi-Fi", ["192.168.1.1"])
                    osascript_mock.assert_not_called()


class TestVpnHelperCli(unittest.TestCase):
    def test_vpn_helper_status_install_uninstall_json(self):
        st_installed = {
            "ok": True,
            "installed": True,
            "up_to_date": True,
            "version": "1",
            "helper_path": privileged_helper.HELPER_PATH,
            "sudoers_path": privileged_helper.SUDOERS_PATH,
            "error": None,
        }
        with mock.patch.object(privileged_helper, "helper_status", return_value=st_installed):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["vpn", "helper", "status", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue()), st_installed)

        with mock.patch.object(cli.sys, "platform", "darwin"):
            with mock.patch.object(privileged_helper, "install", return_value=st_installed):
                with redirect_stdout(io.StringIO()) as out:
                    code = cli.main(["vpn", "helper", "install", "--json"])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out.getvalue())["installed"])

            with mock.patch.object(
                privileged_helper,
                "install",
                side_effect=privileged_helper.PrivilegedHelperError("User canceled"),
            ):
                with redirect_stdout(io.StringIO()) as out:
                    code = cli.main(["vpn", "helper", "install", "--json"])
            self.assertEqual(code, 1)
            fail = json.loads(out.getvalue())
            self.assertFalse(fail["ok"])
            self.assertIn("User canceled", fail["error"])

            st_removed = dict(st_installed, installed=False, up_to_date=False, version="")
            with mock.patch.object(privileged_helper, "uninstall", return_value=st_removed):
                with redirect_stdout(io.StringIO()) as out:
                    code = cli.main(["vpn", "helper", "uninstall", "--json"])
            self.assertEqual(code, 0)
            self.assertFalse(json.loads(out.getvalue())["installed"])

        # vpn status --json exposes helper_installed
        fake_backend = mock.Mock()
        fake_backend.status.return_value = {
            "running": False,
            "pid": None,
            "egress": vpn_backend.EGRESS_DOWN,
            "helper_installed": True,
            "servers": [],
        }
        with mock.patch.object(cli, "VpnBackend", return_value=fake_backend):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["vpn", "status", "--no-egress", "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out.getvalue())["helper_installed"])
