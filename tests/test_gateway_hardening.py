"""Gateway hardening regressions: INPUT filtering, private-destination rejects,
atomic fail-closed firewall refreshes, stale pid files, pushed-route refusal,
closed automatic dials, the relay notifier secret and the compose defaults."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from us_proxy import linux_gateway, vpn_providers

from tests.test_linux_gateway import FakeRunner, chain_rules, make_gateway, make_server, restore_commits

REPO = Path(__file__).resolve().parent.parent
MARK = ["-m", "mark", "--mark", "0x100/0x100"]
WG_ETH_ACCEPT = ["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"]
OUT_ETH_ACCEPT = ["iptables", "-A", "FREEVPN_OUT", *MARK, "-o", "eth0", "-j", "ACCEPT"]
OUT_REJECT = ["iptables", "-A", "FREEVPN_OUT", *MARK, "-j", "REJECT", "--reject-with", "icmp-net-prohibited"]
OUT_TUN_ACCEPT = ["iptables", "-A", "FREEVPN_OUT", *MARK, "-o", "tun0", "-j", "ACCEPT"]


def input_rules(runner, tool, chain, *, last=False):
    return [r for r in chain_rules(runner, chain, last=last) if r[0] == tool]


def expected_input_rules(tool, chain, port="8787"):
    rules = [
        [tool, "-A", chain, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
        [tool, "-A", chain, "-i", "tun0", "-j", "DROP"],
    ]
    for client_if in ("wg0", "tailscale0"):
        rules.append([tool, "-A", chain, "-i", client_if, "-p", "tcp", "--dport", port, "-j", "ACCEPT"])
        rules.append([tool, "-A", chain, "-i", client_if, "-j", "DROP"])
    return rules


def restore_texts(runner, tool):
    return [text for binary, text in runner.restores if binary == f"{tool}-restore"]


def connect_us(gw):
    with mock.patch.object(
        vpn_providers, "fetch_all_servers", return_value=([make_server("riseup", "198.51.100.10")], {})
    ), mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
        return gw.connect(country="US", timeout=5.0)


#: What subprocess.run raises when fork() hits pids_limit.
FORK_EAGAIN = BlockingIOError(11, "Resource temporarily unavailable")


class FailingRunner(FakeRunner):
    """FakeRunner whose matching commands fail: raise ``fail_with`` or exit with it."""

    def __init__(self, pid_file, *, fail_match, fail_with=None, once=True):
        super().__init__(pid_file)
        self.fail_match = fail_match
        self.fail_with = FORK_EAGAIN if fail_with is None else fail_with
        self.once = once
        self.failed: list[list[str]] = []

    def __call__(self, argv, *, input_text=None, timeout=15.0):
        cmd = [str(x) for x in argv]
        if self.fail_match is not None and self.fail_match(cmd):
            self.failed.append(cmd)
            self.commands.append(cmd)
            if cmd[0].endswith("-restore"):
                self.restores.append((cmd[0], input_text or ""))
            if self.once:
                self.fail_match = None
            if isinstance(self.fail_with, BaseException):
                raise self.fail_with
            return subprocess.CompletedProcess(cmd, int(self.fail_with), "", "iptables: fork failed")
        return super().__call__(argv, input_text=input_text, timeout=timeout)


def make_failing_gateway(tmp, **kwargs):
    runner = FailingRunner(Path(tmp) / "openvpn" / "openvpn.pid", **kwargs)
    gw = linux_gateway.LinuxVpnGateway(data_dir=tmp, runner=runner, geo_lookup=lambda **kw: linux_gateway.geo.GeoInfo(
        ip="198.51.100.10", country="United States", country_code="US", city="NYC"
    ))
    return gw, runner


class InputChainTests(unittest.TestCase):
    def test_exact_rules_installed_at_bootstrap_for_v4_and_v6(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            for tool, chain in (("iptables", "FREEVPN_IN"), ("ip6tables", "FREEVPN_IN6")):
                # One whole-table listing says which jumps exist; one restore
                # commit creates/flushes the chain, refills it and puts the
                # jump first; no piecemeal commands and no -C probes.
                self.assertIn([tool, "-S"], runner.commands)
                self.assertFalse([c for c in runner.commands if c[0] == tool and c[1] == "-C"])
                self.assertNotIn([tool, "-N", chain], runner.commands)
                self.assertNotIn([tool, "-F", chain], runner.commands)
                text = restore_texts(runner, tool)[-1]
                self.assertTrue(text.startswith("*filter\n"))
                self.assertTrue(text.endswith("COMMIT\n"))
                self.assertIn(f":{chain} - [0:0]\n", text)
                self.assertIn(f"-F {chain}\n", text)
                self.assertIn(f"-D INPUT -j {chain}\n-I INPUT 1 -j {chain}\n", text)
                self.assertEqual(input_rules(runner, tool, chain), expected_input_rules(tool, chain))
            # eth0 and lo are never mentioned in the INPUT chains, and INPUT's policy is untouched.
            for rule in input_rules(runner, "iptables", "FREEVPN_IN"):
                self.assertNotIn("eth0", rule)
                self.assertNotIn("lo", rule)
            self.assertNotIn(["iptables", "-P", "INPUT", "DROP"], runner.commands)
            self.assertFalse([c for c in runner.commands if c[1:3] == ["-P", "INPUT"]])

    def test_first_boot_only_inserts_the_jump(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            runner.filter_listing = {"iptables": "-P INPUT ACCEPT\n", "ip6tables": "-P INPUT ACCEPT\n"}
            gw.bootstrap()
            for tool, in_chain, out_chain in (
                ("iptables", "FREEVPN_IN", "FREEVPN_OUT"),
                ("ip6tables", "FREEVPN_IN6", "FREEVPN_OUT6"),
            ):
                text = restore_texts(runner, tool)[-1]
                self.assertNotIn("-D INPUT", text)
                self.assertNotIn("-D OUTPUT", text)
                self.assertIn(f"-I INPUT 1 -j {in_chain}\n", text)
                self.assertIn(f"-I OUTPUT 1 -j {out_chain}\n", text)
            self.assertEqual(gw.status()["firewall_error"], "")

    def test_a_fresh_container_has_no_chain_to_probe_and_still_gets_its_rules(self):
        # First boot: no FREEVPN chain exists yet. 3.6.0 probed the jump with
        # ``-C``, which iptables-nft answers with exit 2 ("Chain does not
        # exist"), read that as "not a verdict" and left a new container with
        # no firewall at all. The whole-table listing has no such case: a
        # missing chain simply has no jump in it.
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            runner.filter_listing = {"iptables": "", "ip6tables": ""}
            gw.bootstrap()
            self.assertEqual(gw.status()["firewall_error"], "")
            self.assertFalse([c for c in runner.commands if c[0].startswith("ip") and "-C" in c])
            texts = restore_texts(runner, "iptables")
            self.assertTrue(texts)
            self.assertIn("-I INPUT 1 -j FREEVPN_IN", texts[-1])
            self.assertIn("-I OUTPUT 1 -j FREEVPN_OUT", texts[-1])
            self.assertNotIn("-D INPUT -j FREEVPN_IN", texts[-1])
            self.assertIn(":FREEVPN_HOME_ACCT - [0:0]\n", texts[-1])

    def test_a_duplicated_jump_is_deleted_once_per_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            runner.filter_listing["iptables"] += "-A INPUT -j FREEVPN_IN\n"
            gw.bootstrap()
            text = restore_texts(runner, "iptables")[-1]
            self.assertEqual(text.count("-D INPUT -j FREEVPN_IN\n"), 2)
            self.assertEqual(text.count("-I INPUT 1 -j FREEVPN_IN\n"), 1)
            self.assertEqual(text.count("-D OUTPUT -j FREEVPN_OUT\n"), 1)

    def test_a_listing_that_cannot_answer_fails_the_refresh_closed(self):
        # ``-S`` is the verdict on which jumps exist; exit 4 is the xtables
        # lock (or a broken binary). Reading that as "no jumps" would stack a
        # second jump on every such refresh; instead the refresh fails and
        # the closed rules go in until the watchdog retries.
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_failing_gateway(
                tmp, fail_match=lambda c: c == ["iptables", "-S"], fail_with=4
            )
            gw.bootstrap()
            error = gw.status()["firewall_error"]
            self.assertIn("iptables -S exited 4", error)
            self.assertIn("closed rules installed", error)
            # The refresh never reached its restore: every commit on record is
            # the closed set's, whose listing answered.
            self.assertEqual(len(runner.failed), 1)
            texts = restore_texts(runner, "iptables")
            self.assertTrue(texts)
            for text in texts:
                self.assertNotIn("-o eth0 -j ACCEPT", text)
            self.assertIn(["iptables", "-P", "FORWARD", "DROP"], runner.commands)
            # A lock that never clears cannot install the closed set either,
            # but FORWARD is already policy DROP by then, and the error says so.
            gw2, _runner2 = make_failing_gateway(
                tmp, fail_match=lambda c: c == ["iptables", "-S"], fail_with=4, once=False
            )
            gw2.bootstrap()
            self.assertIn("installing the closed rules failed too", gw2.status()["firewall_error"])

    def test_web_port_is_the_configured_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp, web_port=9000)
            gw.bootstrap()
            self.assertEqual(
                input_rules(runner, "iptables", "FREEVPN_IN"),
                expected_input_rules("iptables", "FREEVPN_IN", port="9000"),
            )

    def test_rebuilt_atomically_on_every_firewall_refresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            self.assertTrue(connect_us(gw)["running"])
            for transition in ("connect", "disconnect", "killswitch"):
                runner.clear()
                if transition == "disconnect":
                    with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                        gw.disconnect()
                elif transition == "killswitch":
                    with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                        gw.set_killswitch(False)
                else:
                    gw._apply_firewall(vpn_running=True)
                self.assertEqual(len(restore_texts(runner, "iptables")), 1, transition)
                self.assertEqual(len(restore_texts(runner, "ip6tables")), 1, transition)
                # Both chains ride in the same commit, so neither is ever empty.
                text = restore_texts(runner, "iptables")[0]
                self.assertLess(text.index("-F FREEVPN_IN\n"), text.index("COMMIT"))
                self.assertLess(text.index("-F FREEVPN_OUT\n"), text.index("COMMIT"))
                self.assertEqual(
                    input_rules(runner, "iptables", "FREEVPN_IN"),
                    expected_input_rules("iptables", "FREEVPN_IN"),
                    transition,
                )
                self.assertEqual(
                    input_rules(runner, "ip6tables", "FREEVPN_IN6"),
                    expected_input_rules("ip6tables", "FREEVPN_IN6"),
                    transition,
                )


class MarkedTrafficPrivateDestinationTests(unittest.TestCase):
    REJECTS = [
        ["iptables", "-A", "FREEVPN_OUT", *MARK, "-o", "lo", "-j", "REJECT", "--reject-with", "icmp-net-prohibited"],
        ["iptables", "-A", "FREEVPN_OUT", *MARK, "-d", "172.20.0.2/32", "-j", "REJECT", "--reject-with", "icmp-net-prohibited"],
    ] + [
        ["iptables", "-A", "FREEVPN_OUT", *MARK, "-d", cidr, "-j", "REJECT", "--reject-with", "icmp-net-prohibited"]
        for cidr in (
            "127.0.0.0/8",
            "10.66.66.0/24",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
        )
    ]

    def test_rejects_precede_every_accept_and_the_chain_ends_closed_in_both_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()  # idle: passthrough
            out4 = chain_rules(runner, "FREEVPN_OUT", last=True)
            self.assertEqual(out4[: len(self.REJECTS)], self.REJECTS)
            self.assertEqual(out4[len(self.REJECTS):], [OUT_TUN_ACCEPT, OUT_ETH_ACCEPT, OUT_REJECT])
            self.assertFalse([c for c in out4 if "lo" in c and c[-1] == "ACCEPT"])

            runner.restores.clear()
            self.assertTrue(connect_us(gw)["running"])  # armed: no eth0
            out4 = chain_rules(runner, "FREEVPN_OUT", last=True)
            self.assertEqual(out4[: len(self.REJECTS)], self.REJECTS)
            self.assertEqual(out4[len(self.REJECTS):], [OUT_TUN_ACCEPT, OUT_REJECT])
            # connect() refreshes the firewall before dialing and once verified.
            self.assertEqual(
                chain_rules(runner, "FREEVPN_OUT6"),
                [["ip6tables", "-A", "FREEVPN_OUT6", *MARK, "-j", "REJECT", "--reject-with", "icmp6-adm-prohibited"]] * 2,
            )


class XtablesLockWaitTests(unittest.TestCase):
    """The real runner waits for the xtables lock: another netfilter user in
    the container must not turn a ``-C`` probe into "jump absent" (and so a
    duplicate jump) or a restore into the closed ruleset."""

    def test_iptables_commands_get_a_wait(self):
        self.assertEqual(
            linux_gateway._with_xtables_wait(["iptables", "-C", "INPUT", "-j", "X"]),
            ["iptables", "-w", linux_gateway.XTABLES_LOCK_WAIT, "-C", "INPUT", "-j", "X"],
        )
        self.assertEqual(
            linux_gateway._with_xtables_wait(["ip6tables-restore", "--noflush"]),
            ["ip6tables-restore", "-w", linux_gateway.XTABLES_LOCK_WAIT, "--noflush"],
        )
        # Already waiting, or not an xtables tool: untouched.
        self.assertEqual(linux_gateway._with_xtables_wait(["iptables", "-w", "-L"]), ["iptables", "-w", "-L"])
        self.assertEqual(linux_gateway._with_xtables_wait(["ip", "route", "show"]), ["ip", "route", "show"])
        self.assertEqual(linux_gateway._with_xtables_wait([]), [])

    def test_default_runner_applies_it(self):
        done = subprocess.CompletedProcess(["x"], 0, "", "")
        with mock.patch.object(linux_gateway.subprocess, "run", return_value=done) as run:
            linux_gateway._default_runner(["iptables-restore", "--noflush"], input_text="*filter\nCOMMIT\n")
        argv = run.call_args.args[0]
        self.assertEqual(argv[:3], ["iptables-restore", "-w", linux_gateway.XTABLES_LOCK_WAIT])
        self.assertEqual(run.call_args.kwargs["input"], "*filter\nCOMMIT\n")


class FirewallFailClosedTests(unittest.TestCase):
    """A refresh that dies half way never leaves an open chain behind."""

    def _after_failure(self, runner):
        idx = runner.commands.index(runner.failed[0])
        return runner.commands[idx + 1:]

    def test_fork_failure_mid_refresh_installs_the_closed_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_failing_gateway(tmp, fail_match=lambda c: c[0] == "iptables-restore")
            gw.bootstrap()  # idle with kill switch on: would be passthrough
            after = self._after_failure(runner)
            # The fallback drops all forwarding and reinstalls both chains closed.
            self.assertEqual(after[:2], [["iptables", "-P", "FORWARD", "DROP"], ["iptables", "-F", "FORWARD"]])
            self.assertNotIn(WG_ETH_ACCEPT, runner.rules)
            closed = chain_rules(runner, "FREEVPN_OUT", last=True)
            self.assertNotIn(OUT_ETH_ACCEPT, closed)
            self.assertEqual(closed[-2:], [OUT_TUN_ACCEPT, OUT_REJECT])
            self.assertEqual(
                input_rules(runner, "iptables", "FREEVPN_IN", last=True),
                expected_input_rules("iptables", "FREEVPN_IN"),
            )
            st = gw.status()
            self.assertIn("firewall refresh failed", st["firewall_error"])
            self.assertIn("Resource temporarily unavailable", st["firewall_error"])
            self.assertIn("closed rules installed", st["firewall_error"])

            # The watchdog retries the refresh once the runner works again and
            # the intended (passthrough) rules come back.
            runner.clear()
            self.assertNotEqual(gw._watchdog_tick(), "firewall_retry")
            self.assertEqual(gw.status()["firewall_error"], "")
            self.assertIn(WG_ETH_ACCEPT, runner.rules)
            self.assertIn(OUT_ETH_ACCEPT, chain_rules(runner, "FREEVPN_OUT", last=True))

    def test_restore_exit_code_counts_as_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_failing_gateway(
                tmp, fail_match=lambda c: c[0] == "iptables-restore", fail_with=2
            )
            gw.bootstrap()
            self.assertIn("iptables-restore --noflush exited 2", gw.status()["firewall_error"])
            # Two commits: the failed passthrough one and the closed fallback.
            commits = restore_commits(runner, "iptables")
            self.assertEqual(len(commits), 2)
            self.assertNotIn(OUT_ETH_ACCEPT, commits[-1])
            self.assertIn(OUT_REJECT, commits[-1])

    def test_total_failure_is_reported_and_retried_not_raised(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_failing_gateway(tmp, fail_match=lambda c: c[0].startswith("iptables"), once=False)
            gw.bootstrap()  # must not raise
            err = gw.status()["firewall_error"]
            self.assertIn("firewall refresh failed", err)
            self.assertIn("installing the closed rules failed too", err)
            self.assertEqual(gw._watchdog_tick(), "firewall_retry")
            runner.fail_match = None
            self.assertNotEqual(gw._watchdog_tick(), "firewall_retry")
            self.assertEqual(gw.status()["firewall_error"], "")

    def test_ip6tables_failure_is_logged_not_fatal(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_failing_gateway(tmp, fail_match=lambda c: c[0].startswith("ip6tables"), once=False)
            with mock.patch("builtins.print") as printed:
                gw.bootstrap()
            self.assertEqual(gw.status()["firewall_error"], "")
            self.assertIn(WG_ETH_ACCEPT, runner.rules)
            self.assertTrue(any("IPv6 rules not refreshed" in str(c) for c in printed.call_args_list))

    def test_connect_does_not_get_stuck_connecting_when_a_refresh_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_failing_gateway(tmp, fail_match=lambda c: False)
            gw.bootstrap()
            runner.fail_match = lambda c: c[0] == "iptables-restore"
            with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([], {})):
                st = gw.connect(country="US")
            self.assertFalse(st["connecting"])
            self.assertIn("firewall refresh failed", st["firewall_error"])
            self.assertEqual(gw._watchdog_tick(), "idle")  # retry succeeded first


class SingboxServerRouteTests(unittest.TestCase):
    def test_private_destinations_are_rejected_before_final(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            cfg = gw.build_singbox_server_config()
            route = cfg["route"]
            self.assertEqual(
                route["rules"],
                [
                    {"action": "resolve", "strategy": "ipv4_only"},
                    {"ip_is_private": True, "action": "reject"},
                    {
                        "ip_cidr": [
                            "0.0.0.0/8",
                            "100.64.0.0/10",
                            "169.254.0.0/16",
                            "192.0.0.0/24",
                            "198.18.0.0/15",
                            "224.0.0.0/4",
                            "240.0.0.0/4",
                            "::1/128",
                            "fc00::/7",
                            "fe80::/10",
                            "ff00::/8",
                        ],
                        "action": "reject",
                    },
                ],
            )
            self.assertEqual(route["final"], "direct")
            self.assertEqual(list(route), ["default_domain_resolver", "rules", "final"])
            # The written server config carries the same rules.
            gw.bootstrap()
            on_disk = json.loads(gw.singbox_config_file.read_text("utf-8"))
            self.assertEqual(on_disk["route"]["rules"], route["rules"])


class FailClosedRestartTests(unittest.TestCase):
    def _restart(self, tmp, runner_hook=None):
        """A second gateway over the same data dir, as after `docker compose up`."""
        runner2 = FakeRunner(Path(tmp) / "openvpn" / "openvpn.pid")
        gw2 = linux_gateway.LinuxVpnGateway(
            data_dir=tmp, runner=runner2, geo_lookup=lambda **kw: linux_gateway.geo.GeoInfo(
                ip="198.51.100.10", country="United States", country_code="US", city="NYC"
            )
        )
        return gw2, runner2

    def test_state_file_records_user_disconnected(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw.bootstrap()
            self.assertTrue(connect_us(gw)["running"])
            saved = json.loads(gw.state_file.read_text("utf-8"))
            self.assertIs(saved["user_disconnected"], False)
            self.assertEqual((saved["mode"], saved["country"]), ("vpn", "US"))
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                gw.disconnect()
            self.assertIs(json.loads(gw.state_file.read_text("utf-8"))["user_disconnected"], True)
            self.assertNotIn("user_disconnected", gw.status())

    def test_armed_tunnel_comes_back_closed_and_redials(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw.bootstrap()
            self.assertTrue(connect_us(gw)["running"])
            self.assertFalse(gw._user_disconnected)

            gw2, runner2 = self._restart(tmp)
            self.assertEqual(gw2._resume_country, "US")
            # OpenVPN is gone with the old container: alive only once re-launched.
            alive = lambda pid, **kw: any(c[0].endswith("openvpn") for c in runner2.commands)  # noqa: E731
            with mock.patch.object(
                vpn_providers, "fetch_all_servers", return_value=([make_server("riseup", "198.51.100.10")], {})
            ), mock.patch.object(linux_gateway, "_pid_alive", side_effect=alive):
                st = gw2.bootstrap()
                self.assertTrue(st["connecting"] or st["running"])
                self.assertIsNotNone(gw2._async_thread)
                gw2._async_thread.join(timeout=10)
                self.assertFalse(gw2._async_thread.is_alive())
                final = gw2.status()
            self.assertTrue(final["running"])
            self.assertEqual(final["country"], "US")
            # At no point between boot and the verified reconnect was wg0 -> eth0
            # (or marked traffic on eth0) allowed.
            self.assertNotIn(WG_ETH_ACCEPT, runner2.rules)
            self.assertNotIn(OUT_ETH_ACCEPT, chain_rules(runner2, "FREEVPN_OUT"))
            self.assertIn(OUT_REJECT, chain_rules(runner2, "FREEVPN_OUT"))
            self.assertFalse(gw2._user_disconnected)
            self.assertIsNone(gw2._resume_country)

    def test_restart_after_user_disconnect_keeps_passthrough(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw.bootstrap()
            self.assertTrue(connect_us(gw)["running"])
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                gw.disconnect()
            gw2, runner2 = self._restart(tmp)
            self.assertIsNone(gw2._resume_country)
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                gw2.bootstrap()
            self.assertIn(WG_ETH_ACCEPT, runner2.rules)
            self.assertIsNone(gw2._async_thread)

    def test_restart_with_killswitch_off_or_legacy_state_keeps_passthrough(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw.bootstrap()
            self.assertTrue(connect_us(gw)["running"])
            state_file = gw.state_file
            raw = json.loads(state_file.read_text("utf-8"))

            legacy = {k: v for k, v in raw.items() if k != "user_disconnected"}
            state_file.write_text(json.dumps(legacy), encoding="utf-8")
            gw2, runner2 = self._restart(tmp)
            self.assertIsNone(gw2._resume_country)

            off = dict(raw, killswitch=False)
            state_file.write_text(json.dumps(off), encoding="utf-8")
            gw3, runner3 = self._restart(tmp)
            self.assertIsNone(gw3._resume_country)
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                gw3.bootstrap()
            self.assertIn(WG_ETH_ACCEPT, runner3.rules)

            home = dict(raw, mode="home")
            state_file.write_text(json.dumps(home), encoding="utf-8")
            gw4, _ = self._restart(tmp)
            self.assertIsNone(gw4._resume_country)

    def test_scheduled_boot_auto_connect_keeps_resume_armed(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw.bootstrap()
            self.assertTrue(connect_us(gw)["running"])
            gw2, runner2 = self._restart(tmp)
            with mock.patch.object(gw2._schedule, "get", return_value={"auto_connect": {"enabled": True, "country": "US", "provider": None}}), \
                    mock.patch.object(gw2, "connect_async", return_value={}) as ca, \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                gw2.bootstrap()
            ca.assert_called_once_with(country="US", provider=None, _resume=True)
            self.assertNotIn(WG_ETH_ACCEPT, runner2.rules)


class StalePidTests(unittest.TestCase):
    """A pid file from the previous container never passes for OpenVPN."""

    def _proc(self, tmp, pid, comm, argv0="/usr/sbin/openvpn"):
        proc = Path(tmp) / "proc" / str(pid)
        proc.mkdir(parents=True, exist_ok=True)
        (proc / "comm").write_text(comm + "\n", encoding="utf-8")
        (proc / "cmdline").write_bytes(argv0.encode() + b"\0--daemon\0")
        return Path(tmp) / "proc"

    def test_pid_alive_checks_comm_then_cmdline(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._proc(tmp, 57, "tailscaled", argv0="/usr/local/bin/tailscaled")
            self._proc(tmp, 58, "openvpn")
            self._proc(tmp, 59, "sh", argv0="/usr/sbin/openvpn")  # comm truncated/renamed: cmdline decides
            with mock.patch.object(linux_gateway, "PROC_ROOT", proc), mock.patch.object(os, "kill", return_value=None):
                self.assertFalse(linux_gateway._pid_alive(57, comm="openvpn"))
                self.assertTrue(linux_gateway._pid_alive(58, comm="openvpn"))
                self.assertTrue(linux_gateway._pid_alive(59, comm="openvpn"))
                self.assertFalse(linux_gateway._pid_alive(60, comm="openvpn"))  # gone between kill and read
                self.assertTrue(linux_gateway._pid_alive(57))  # no comm: plain liveness as before
            # Without /proc (macOS) the identity check is skipped, not failed.
            with mock.patch.object(linux_gateway, "PROC_ROOT", Path(tmp) / "nope"), \
                    mock.patch.object(os, "kill", return_value=None):
                self.assertTrue(linux_gateway._pid_alive(57, comm="openvpn"))
            with mock.patch.object(os, "kill", side_effect=ProcessLookupError):
                self.assertFalse(linux_gateway._pid_alive(57, comm="openvpn"))

    def test_bootstrap_unlinks_a_reused_pid_and_never_signals_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._proc(tmp, 57, "tailscaled", argv0="/usr/local/bin/tailscaled")
            gw, runner = make_gateway(tmp)
            gw.pid_file.parent.mkdir(parents=True, exist_ok=True)
            gw.pid_file.write_text("57\n", encoding="utf-8")
            with mock.patch.object(linux_gateway, "PROC_ROOT", proc), \
                    mock.patch.object(os, "kill", return_value=None) as kill:
                self.assertFalse(gw._is_openvpn_running())
                st = gw.bootstrap()
                self.assertFalse(gw.pid_file.exists())
                self.assertFalse(st["running"])
                # Idle at boot: the closed firewall for a "running" tunnel was not installed.
                self.assertIn(WG_ETH_ACCEPT, runner.rules)
                # A connect's cleanup must not SIGTERM/SIGKILL whatever owns pid 57 now.
                gw.pid_file.write_text("57\n", encoding="utf-8")
                gw._stop_openvpn_process()
                self.assertFalse(gw.pid_file.exists())
            for call in kill.call_args_list:
                self.assertEqual(call.args[1], 0, call)

    def test_bootstrap_keeps_a_pid_that_is_really_openvpn(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._proc(tmp, 58, "openvpn")
            gw, runner = make_gateway(tmp)
            gw.pid_file.parent.mkdir(parents=True, exist_ok=True)
            gw.pid_file.write_text("58\n", encoding="utf-8")
            with mock.patch.object(linux_gateway, "PROC_ROOT", proc), mock.patch.object(os, "kill", return_value=None):
                gw.bootstrap()
                self.assertTrue(gw.pid_file.exists())
                self.assertTrue(gw._is_openvpn_running())
            self.assertNotIn(WG_ETH_ACCEPT, runner.rules)


class PullFilterTests(unittest.TestCase):
    def test_profile_refuses_every_pushed_route_and_dangerous_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw._build_profile([make_server("riseup", "198.51.100.10")])
            lines = gw.profile_file.read_text("utf-8").splitlines()
            # route-nopull drops every pushed route/redirect-gateway (a prefix
            # filter is a raw strncmp that "route  10." or "route 012." slips
            # past); the gateway installs its own default via tun0.
            self.assertIn("route-nopull", lines)
            self.assertIn("redirect-gateway def1", lines)
            self.assertLess(lines.index("route-nopull"), lines.index("redirect-gateway def1"))
            self.assertFalse([ln for ln in lines if ln.startswith('pull-filter ignore "route ')])
            self.assertFalse([o for o in linux_gateway.PULL_FILTER_IGNORES if o.startswith("route ")])
            for option in (
                "dhcp-option",
                "route-ipv6",
                "ifconfig-ipv6",
                "tun-ipv6",
                "setenv",
                "block-outside-dns",
            ):
                self.assertIn(f'pull-filter ignore "{option}"', lines, option)
            self.assertNotIn('pull-filter ignore "dhcp-option DNS"', lines)
            self.assertNotIn('pull-filter ignore "redirect-gateway"', lines)
            self.assertNotIn('pull-filter ignore "route-gateway"', lines)
            self.assertNotIn("allow-pull-fqdn", lines)
            self.assertNotIn("route-noexec", lines)
            # The volunteer (auth) profile carries the same routing policy.
            gw._build_profile([make_server("vpngate", "203.0.113.5")])
            volunteer = gw.profile_file.read_text("utf-8").splitlines()
            self.assertIn("route-nopull", volunteer)
            self.assertIn("redirect-gateway def1", volunteer)
            self.assertTrue(all(f'pull-filter ignore "{o}"' in volunteer for o in linux_gateway.PULL_FILTER_IGNORES))

    def test_openvpn_still_runs_as_root_with_script_security_1(self):
        # Privilege drop deliberately not added: the profile lists several
        # remotes, and a ping-restart onto a relay that assigns a different
        # address needs root to reconfigure tun0 (see PULL_FILTER_IGNORES).
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            connect_us(gw)
            argv = [c for c in runner.commands if c[0].endswith("openvpn")][0]
            self.assertNotIn("--user", argv)
            self.assertIn("--script-security", argv)
            self.assertEqual(argv[argv.index("--script-security") + 1], "1")


class ProfileHostValidationTests(unittest.TestCase):
    """Provider ip/hostname fields never reach a ``remote`` line unchecked."""

    EVIL_HOST = "relay.example.net\nscript-security 2\nup /tmp/pwn.sh\n#"
    EVIL_IP = "1.2.3.4 1194 udp\nscript-security 2\nup /tmp/pwn.sh\n#"

    def test_relay_with_injected_hostname_or_ip_is_skipped(self):
        bad_host = make_server("riseup", "", sid="riseup:bad-host")
        bad_host.hostname = self.EVIL_HOST
        bad_ip = make_server("riseup", self.EVIL_IP, sid="riseup:bad-ip")
        bad_ip.hostname = "fine.example.net"
        spaced = make_server("riseup", " 198.51.100.7", sid="riseup:spaced")
        good = make_server("riseup", "198.51.100.10")
        named = make_server("riseup", "", sid="riseup:named")
        named.hostname = "us1.riseup.net"
        with mock.patch("builtins.print") as printed:
            primary, _blocks, _cfg, remotes = linux_gateway.LinuxVpnGateway._collect_profile_parts(
                [bad_host, bad_ip, spaced, good, named], max_remotes=6
            )
        self.assertIs(primary, good)
        self.assertEqual(remotes, [("198.51.100.10", 1194, "udp"), ("us1.riseup.net", 1194, "udp")])
        reasons = " ".join(str(c) for c in printed.call_args_list)
        self.assertIn("riseup:bad-host", reasons)
        self.assertIn("riseup:bad-ip", reasons)
        self.assertIn("riseup:spaced", reasons)

    def test_profile_never_contains_injected_directives(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            evil = make_server("riseup", self.EVIL_IP)
            evil.hostname = self.EVIL_HOST
            with mock.patch("builtins.print"):
                with self.assertRaises(linux_gateway.LinuxGatewayError):
                    gw._build_profile([evil])
                gw._build_profile([evil, make_server("riseup", "198.51.100.10")])
            text = gw.profile_file.read_text("utf-8")
            self.assertNotIn("script-security", text)
            self.assertNotIn("/tmp/pwn.sh", text)
            self.assertEqual([ln for ln in text.splitlines() if ln.startswith("remote ")], ["remote 198.51.100.10 1194 udp"])

    def test_hostname_regex_is_strict(self):
        ok = ("a", "us1.riseup.net", "vpn-1.example.org", "203.0.113.5")
        bad = ("", "-bad.example", "host name", "host\n", "host\nscript-security 2", "a" * 254, "ex_ample.net", "h.st\tx")
        for host in ok:
            self.assertTrue(linux_gateway._HOSTNAME_RE.fullmatch(host), host)
        for host in bad:
            self.assertIsNone(linux_gateway._HOSTNAME_RE.fullmatch(host), repr(host))


class AutomaticConnectStaysClosedTests(unittest.TestCase):
    """Connects the gateway starts on its own dial with the kill switch closed."""

    def _idle_after_user_disconnect(self, tmp):
        gw, runner = make_gateway(tmp, enable_phone_auto_connect=True)
        gw.bootstrap()
        self.assertTrue(connect_us(gw)["running"])
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
            gw.disconnect()
        self.assertTrue(gw._user_disconnected)
        gw._last_user_disconnect_at = 0.0  # past the auto-connect cooldown
        runner.clear()
        return gw, runner

    def _failing_fetch(self, runner, seen):
        def fetch(**_kw):
            seen["wg_eth_open"] = WG_ETH_ACCEPT in runner.rules
            seen["marked_eth_open"] = OUT_ETH_ACCEPT in chain_rules(runner, "FREEVPN_OUT", last=True)
            return ([], {})
        return fetch

    def test_phone_arrival_dials_closed_and_a_failed_dial_stays_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._idle_after_user_disconnect(tmp)
            seen = {}
            with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=self._failing_fetch(runner, seen)), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                gw._phone_auto_connect()
                gw._async_thread.join(5)
            self.assertEqual(seen, {"wg_eth_open": False, "marked_eth_open": False})
            st = gw.status()
            self.assertFalse(st["running"] or st["connecting"])
            self.assertTrue(st["killswitch"])
            self.assertFalse(gw._user_disconnected)
            self.assertNotIn(WG_ETH_ACCEPT, runner.rules)
            self.assertNotIn(OUT_ETH_ACCEPT, chain_rules(runner, "FREEVPN_OUT"))
            self.assertEqual(chain_rules(runner, "FREEVPN_OUT", last=True)[-1], OUT_REJECT)

    def test_boot_schedule_and_prepare_phone_pass_the_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            with mock.patch.object(gw._schedule, "get", return_value={"auto_connect": {"enabled": True, "country": "DE", "provider": None}}), \
                    mock.patch.object(gw, "connect_async", return_value={}) as ca:
                self.assertTrue(gw._maybe_auto_connect())
            ca.assert_called_once_with(country="DE", provider=None, _automatic=True)
            with mock.patch.object(gw, "connect_async", return_value={}) as ca:
                gw.prepare_phone(connect=True, country="DE")
            ca.assert_called_once_with(country="DE", provider=None, _automatic=True)
            # connect_async forwards it to connect(); plain calls keep the public signature.
            with mock.patch.object(gw, "connect", return_value={}) as conn:
                gw.connect_async(country="DE", _automatic=True)
                gw._async_thread.join(5)
                conn.assert_called_once_with(
                    country="DE", provider=None, server_id=None, killswitch=None, index=0, _automatic=True
                )
                conn.reset_mock()
                gw.connect_async(country="DE")
                gw._async_thread.join(5)
                conn.assert_called_once_with(country="DE", provider=None, server_id=None, killswitch=None, index=0)

    def test_prepare_phone_dials_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._idle_after_user_disconnect(tmp)
            seen = {}
            with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=self._failing_fetch(runner, seen)), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                res = gw.prepare_phone(connect=True)
                gw._async_thread.join(5)
            self.assertEqual(res["vpn"], "starting")
            self.assertEqual(seen, {"wg_eth_open": False, "marked_eth_open": False})
            self.assertNotIn(WG_ETH_ACCEPT, runner.rules)

    def test_explicit_user_connect_from_idle_keeps_passthrough_while_dialing(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._idle_after_user_disconnect(tmp)
            seen = {}
            with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=self._failing_fetch(runner, seen)), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                gw.connect(country="US")
            self.assertEqual(seen, {"wg_eth_open": True, "marked_eth_open": True})
            self.assertTrue(gw._user_disconnected)

    def test_killswitch_off_is_passthrough_either_way(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp, killswitch=False, enable_phone_auto_connect=True)
            gw.bootstrap()
            runner.clear()
            with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([], {})), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                gw.connect(country="US", _automatic=True)
            self.assertIn(WG_ETH_ACCEPT, runner.rules)


def _write_certs(tmp):
    cert, key = Path(tmp) / "certs" / "relay.crt", Path(tmp) / "certs" / "relay.key"
    cert.parent.mkdir(parents=True, exist_ok=True)
    cert.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    key.write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")
    return cert, key


class RelayNotifySecretTests(unittest.TestCase):
    def test_notifier_has_its_own_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = _write_certs(tmp)
            gw, _ = make_gateway(tmp, relay_host="relay.example.net", relay_cert=cert, relay_key_file=key)
            gw.bootstrap()
            self.assertTrue(gw.status()["relay_ready"])
            path = Path(tmp) / "tunnel" / "relay_notify_key"
            self.assertTrue(path.is_file())
            self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")
            notify = path.read_text("utf-8").strip()
            self.assertGreaterEqual(len(notify), 32)
            # Distinct from what phones hold (profile key) and from the relay client key.
            self.assertNotEqual(notify, gw._ensure_tunnel_secrets()[1])
            self.assertNotEqual(notify, gw.ensure_relay_key())
            argv = gw._relay_command("/usr/local/bin/freevpn-relay")
            opts = dict(zip(argv[1::2], argv[2::2]))
            self.assertEqual(opts["--notify-secret-file"], str(path))
            self.assertNotIn(notify, " ".join(argv))
            # Persisted: a second gateway over the same data dir reads the same secret.
            gw2, _ = make_gateway(tmp, relay_host="relay.example.net", relay_cert=cert, relay_key_file=key)
            self.assertEqual(gw2.ensure_relay_notify_key(), notify)

    def test_verify_relay_notify_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            key = gw.ensure_relay_notify_key()
            self.assertTrue(gw.verify_relay_notify_key(key))
            for bad in ("", None, key[:-1], key + "x", "k" * 129, "é" * 10, gw._ensure_tunnel_secrets()[1], gw.ensure_relay_key()):
                self.assertFalse(gw.verify_relay_notify_key(bad), repr(bad))
            # The notifier secret is not a profile key either.
            self.assertFalse(gw.verify_profile_key(key))

    def test_short_notify_key_is_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tunnel" / "relay_notify_key"
            path.parent.mkdir(parents=True)
            path.write_text("short\n")
            gw, _ = make_gateway(tmp)
            self.assertGreaterEqual(len(gw.ensure_relay_notify_key()), 32)


class RelayCertificateReadableTests(unittest.TestCase):
    @unittest.skipIf(os.geteuid() == 0, "root reads every file")
    def test_unreadable_key_is_reported_in_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = _write_certs(tmp)
            os.chmod(key, 0o000)
            try:
                gw, _ = make_gateway(tmp, relay_host="relay.example.net", relay_cert=cert, relay_key_file=key)
                with mock.patch("builtins.print") as printed:
                    st = gw.bootstrap()
                self.assertTrue(st["relay_enabled"])
                self.assertFalse(st["relay_ready"])
                self.assertIn("relay certificate not readable", st["relay_error"])
                self.assertIn(str(key), st["relay_error"])
                self.assertTrue(any("relay certificate not readable" in str(c) for c in printed.call_args_list))
                # Fixed on the host: the next check clears the error.
                os.chmod(key, 0o600)
                gw._ensure_relay()
                self.assertEqual(gw.relay_status(), {"relay_enabled": True, "relay_ready": True, "relay_error": ""})
            finally:
                os.chmod(key, 0o600)

    def test_an_unsearchable_certs_directory_is_reported_not_fatal(self):
        # /certs bind-mounted from a 0700 directory owned by another uid: with
        # CAP_DAC_OVERRIDE dropped, root cannot even stat the files.  3.6.0
        # crashed at bootstrap (a restart loop); it is a relay_error now.
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = _write_certs(tmp)
            gw, _ = make_gateway(tmp, relay_host="relay.example.net", relay_cert=cert, relay_key_file=key)
            denied = PermissionError(13, "Permission denied", str(cert))
            with mock.patch.object(Path, "is_file", side_effect=denied), mock.patch("builtins.print"):
                st = gw.bootstrap()
            self.assertTrue(st["relay_enabled"])
            self.assertFalse(st["relay_ready"])
            self.assertIn("relay certificate not readable", st["relay_error"])
            self.assertIn("Permission denied", st["relay_error"])
            self.assertIn("DAC_READ_SEARCH", st["relay_error"])
            # Fixed on the host: the next check clears the error.
            gw._ensure_relay()
            self.assertEqual(gw.relay_status()["relay_error"], "")

    def test_missing_files_are_not_an_error_and_disabled_relay_reports_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp, relay_host="relay.example.net")
            gw.bootstrap()
            self.assertEqual(gw.relay_status(), {"relay_enabled": True, "relay_ready": False, "relay_error": ""})
            gw_off, _ = make_gateway(tmp)
            gw_off.bootstrap()
            self.assertEqual(gw_off.relay_status(), {"relay_enabled": False, "relay_ready": False, "relay_error": ""})


class EmptyHostDefaultsTests(unittest.TestCase):
    def test_gateway_works_with_no_hosts_configured(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp, wg_lan_host="", wg_public_host="", public_url="")
            gw.bootstrap()
            wg = gw.render_client_config()
            self.assertTrue(wg["ok"])
            self.assertEqual(wg["endpoint"], "127.0.0.1:51820")
            self.assertEqual(wg["presets"], [])
            tunnel = gw.render_tunnel_client_config()
            self.assertTrue(tunnel["ok"])
            self.assertEqual(tunnel["origin"], "http://127.0.0.1:8787")
            phone = gw.render_tunnel_client_config("http://192.0.2.9:8787")
            self.assertEqual(phone["origin"], "http://192.0.2.9:8787")


class ComposeDefaultsTests(unittest.TestCase):
    """Text assertions on purpose: CI installs only pytest, so a PyYAML-gated
    test would be skipped there and a reverted hardening option would pass."""

    def setUp(self):
        self.text = (REPO / "docker-compose.yml").read_text("utf-8")
        self.override = (REPO / "docker-compose.override.example.yml").read_text("utf-8")

    def test_no_personal_hosts_and_empty_defaults(self):
        for leaked in ("192.168.18.57", "103.206.79.2", "labyrinth"):
            self.assertNotIn(leaked, self.text)
        for var in ("FREEVPN_WG_LAN", "FREEVPN_WG_PUBLIC", "FREEVPN_PUBLIC_URL", "FREEVPN_TOKEN"):
            self.assertIn(f'{var}: "${{{var}:-}}"', self.text, var)

    def test_hardening_options(self):
        service = self.text[self.text.index("  freevpn-gateway:\n"):self.text.index("\nvolumes:\n")]
        service = "\n".join(ln for ln in service.splitlines() if not ln.lstrip().startswith("#")) + "\n"
        self.assertIn("    cap_drop:\n      - ALL\n", service)
        self.assertIn("    cap_add:\n      - NET_ADMIN\n", service)
        self.assertEqual(service.count("    cap_add:\n"), 1)
        self.assertNotIn("NET_RAW", service)
        self.assertNotIn("SYS_ADMIN", service)
        self.assertIn("    security_opt:\n      - no-new-privileges:true\n", service)
        self.assertIn("    pids_limit: 512\n", service)
        self.assertIn("    devices:\n      - /dev/net/tun:/dev/net/tun\n", service)
        self.assertNotIn("read_only", service)
        self.assertNotIn("privileged", service)
        self.assertNotIn("network_mode", service)
        self.assertIn("  freevpn-gateway:\n", self.override)
        self.assertIn("# read_only: true", self.override)


if __name__ == "__main__":
    unittest.main()


class FirewallBatchingTests(unittest.TestCase):
    """A refresh is one listing and one commit per address family."""

    def test_a_refresh_forks_four_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            for vpn_running in (True, False):
                runner.clear()
                gw._apply_firewall(vpn_running=vpn_running)
                self.assertEqual(
                    runner.commands,
                    [
                        ["iptables", "-S"],
                        ["iptables-restore", "--noflush"],
                        ["ip6tables", "-S"],
                        ["ip6tables-restore", "--noflush"],
                    ],
                )
                self.assertEqual(gw.status()["firewall_error"], "")

    def test_one_commit_carries_every_invariant(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            runner.clear()
            gw._apply_firewall(vpn_running=True)  # armed: no eth0 anywhere
            text = restore_texts(runner, "iptables")[0]
            # filter first: a commit that dies part way never opened anything.
            self.assertEqual([ln for ln in text.splitlines() if ln.startswith("*")], ["*filter", "*nat", "*mangle"])
            self.assertEqual(text.count("COMMIT\n"), 3)
            rules = runner.rules
            for rule in (
                ["iptables", "-P", "FORWARD", "DROP"],
                ["iptables", "-F", "FORWARD"],
                ["iptables", "-A", "FORWARD", "-j", "FREEVPN_HOME_ACCT"],
                ["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "tun0", "-j", "ACCEPT"],
                ["iptables", "-A", "FORWARD", "-i", "tun0", "-o", "wg0", "-m", "conntrack",
                 "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
                ["iptables", "-A", "FORWARD", "-i", "tailscale0", "-o", "tun0", "-j", "ACCEPT"],
                ["iptables", "-A", "FORWARD", "-i", "tun0", "-o", "tailscale0", "-m", "conntrack",
                 "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
                ["iptables", "-t", "nat", "-F", "POSTROUTING"],
                ["iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "tun0", "-j", "MASQUERADE"],
                ["iptables", "-t", "mangle", "-F", "FORWARD"],
                ["iptables", "-t", "mangle", "-A", "FORWARD", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
                 "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
                ["ip6tables", "-P", "FORWARD", "DROP"],
                ["ip6tables", "-F", "FORWARD"],
                ["ip6tables", "-A", "FORWARD", "-i", "wg0", "-j", "REJECT", "--reject-with", "icmp6-adm-prohibited"],
                ["ip6tables", "-A", "FORWARD", "-i", "tailscale0", "-j", "REJECT", "--reject-with",
                 "icmp6-adm-prohibited"],
            ):
                self.assertIn(rule, rules)
            self.assertNotIn(WG_ETH_ACCEPT, rules)
            self.assertFalse([r for r in rules if "eth0" in r and r[-1] in ("ACCEPT", "MASQUERADE")])
            # The policy is set before the flush, in the same transaction.
            filter4 = restore_commits(runner, "iptables")[0]
            self.assertLess(text.index(":FORWARD DROP [0:0]"), text.index("-F FORWARD"))
            self.assertIn(["iptables", "-F", "FREEVPN_IN"], filter4)
            self.assertIn(["iptables", "-F", "FREEVPN_OUT"], filter4)
