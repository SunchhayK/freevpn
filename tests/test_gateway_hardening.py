"""Gateway hardening regressions: INPUT filtering, private-destination rejects,
fail-closed restarts, pushed-option filters and the compose defaults."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from us_proxy import linux_gateway, vpn_providers

from tests.test_linux_gateway import FakeRunner, chain_rules, make_gateway, make_server

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover - PyYAML is optional for the suite
    yaml = None

REPO = Path(__file__).resolve().parent.parent
MARK = ["-m", "mark", "--mark", "0x100/0x100"]
WG_ETH_ACCEPT = ["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"]
OUT_ETH_ACCEPT = ["iptables", "-A", "FREEVPN_OUT", *MARK, "-o", "eth0", "-j", "ACCEPT"]


def input_rules(commands, tool, chain):
    return [c for c in commands if c[0] == tool and c[1] == "-A" and c[2] == chain]


def expected_input_rules(tool, chain, port="8787"):
    rules = [
        [tool, "-A", chain, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
        [tool, "-A", chain, "-i", "tun0", "-j", "DROP"],
    ]
    for client_if in ("wg0", "tailscale0"):
        rules.append([tool, "-A", chain, "-i", client_if, "-p", "tcp", "--dport", port, "-j", "ACCEPT"])
        rules.append([tool, "-A", chain, "-i", client_if, "-j", "DROP"])
    return rules


def connect_us(gw):
    with mock.patch.object(
        vpn_providers, "fetch_all_servers", return_value=([make_server("riseup", "198.51.100.10")], {})
    ), mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
        return gw.connect(country="US", timeout=5.0)


class InputChainTests(unittest.TestCase):
    def test_exact_rules_installed_at_bootstrap_for_v4_and_v6(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            for tool, chain in (("iptables", "FREEVPN_IN"), ("ip6tables", "FREEVPN_IN6")):
                self.assertIn([tool, "-N", chain], runner.commands)
                self.assertIn([tool, "-D", "INPUT", "-j", chain], runner.commands)
                self.assertIn([tool, "-I", "INPUT", "1", "-j", chain], runner.commands)
                self.assertIn([tool, "-F", chain], runner.commands)
                self.assertEqual(input_rules(runner.commands, tool, chain), expected_input_rules(tool, chain))
            # eth0 and lo are never mentioned in the INPUT chains, and INPUT's policy is untouched.
            for rule in input_rules(runner.commands, "iptables", "FREEVPN_IN"):
                self.assertNotIn("eth0", rule)
                self.assertNotIn("lo", rule)
            self.assertNotIn(["iptables", "-P", "INPUT", "DROP"], runner.commands)

    def test_web_port_is_the_configured_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp, web_port=9000)
            gw.bootstrap()
            self.assertEqual(
                input_rules(runner.commands, "iptables", "FREEVPN_IN"),
                expected_input_rules("iptables", "FREEVPN_IN", port="9000"),
            )

    def test_rebuilt_on_every_firewall_refresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            self.assertTrue(connect_us(gw)["running"])
            for transition in ("connect", "disconnect", "killswitch"):
                runner.commands.clear()
                if transition == "disconnect":
                    with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                        gw.disconnect()
                elif transition == "killswitch":
                    with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                        gw.set_killswitch(False)
                else:
                    runner.commands.clear()
                    gw._apply_firewall(vpn_running=True)
                self.assertIn(["iptables", "-F", "FREEVPN_IN"], runner.commands, transition)
                self.assertEqual(
                    input_rules(runner.commands, "iptables", "FREEVPN_IN"),
                    expected_input_rules("iptables", "FREEVPN_IN"),
                    transition,
                )
                self.assertEqual(
                    input_rules(runner.commands, "ip6tables", "FREEVPN_IN6"),
                    expected_input_rules("ip6tables", "FREEVPN_IN6"),
                    transition,
                )


class MarkedTrafficPrivateDestinationTests(unittest.TestCase):
    REJECTS = [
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

    def test_rejects_precede_every_accept_in_passthrough_and_armed_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()  # idle: passthrough
            out4 = chain_rules(runner.commands, "FREEVPN_OUT")
            self.assertEqual(out4[: len(self.REJECTS)], self.REJECTS)
            self.assertEqual(
                out4[len(self.REJECTS):],
                [["iptables", "-A", "FREEVPN_OUT", *MARK, "-o", "tun0", "-j", "ACCEPT"], OUT_ETH_ACCEPT],
            )
            self.assertFalse([c for c in out4 if "lo" in c])

            runner.commands.clear()
            self.assertTrue(connect_us(gw)["running"])  # armed: no eth0
            out4 = chain_rules(runner.commands, "FREEVPN_OUT")[-(len(self.REJECTS) + 2):]
            self.assertEqual(out4[: len(self.REJECTS)], self.REJECTS)
            self.assertEqual(
                out4[len(self.REJECTS):],
                [
                    ["iptables", "-A", "FREEVPN_OUT", *MARK, "-o", "tun0", "-j", "ACCEPT"],
                    ["iptables", "-A", "FREEVPN_OUT", *MARK, "-j", "REJECT", "--reject-with", "icmp-net-prohibited"],
                ],
            )
            # connect() refreshes the firewall before dialing and once verified.
            self.assertEqual(
                chain_rules(runner.commands, "FREEVPN_OUT6"),
                [["ip6tables", "-A", "FREEVPN_OUT6", *MARK, "-j", "REJECT", "--reject-with", "icmp6-adm-prohibited"]] * 2,
            )

    def test_wireguard_subnet_constant_is_in_the_reject_list(self):
        self.assertIn(linux_gateway.WG_SUBNET, linux_gateway.TUNNEL_PRIVATE_V4)
        self.assertEqual(linux_gateway.TUNNEL_PRIVATE_V4[0], "127.0.0.0/8")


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
            alive = lambda pid: any(c[0].endswith("openvpn") for c in runner2.commands)  # noqa: E731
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
            self.assertNotIn(WG_ETH_ACCEPT, runner2.commands)
            self.assertNotIn(OUT_ETH_ACCEPT, runner2.commands)
            self.assertIn(
                ["iptables", "-A", "FREEVPN_OUT", *MARK, "-j", "REJECT", "--reject-with", "icmp-net-prohibited"],
                runner2.commands,
            )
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
            self.assertIn(WG_ETH_ACCEPT, runner2.commands)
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
            self.assertIn(WG_ETH_ACCEPT, runner3.commands)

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
            self.assertNotIn(WG_ETH_ACCEPT, runner2.commands)


class PullFilterTests(unittest.TestCase):
    def test_profile_ignores_dangerous_pushed_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw._build_profile([make_server("riseup", "198.51.100.10")])
            lines = gw.profile_file.read_text("utf-8").splitlines()
            for option in (
                "dhcp-option",
                "route-ipv6",
                "ifconfig-ipv6",
                "tun-ipv6",
                "setenv",
                "block-outside-dns",
                "route 10.66.66.",
                "route 10.",
                "route 172.",
                "route 192.168.",
                "route 127.",
                "route 169.254.",
            ):
                self.assertIn(f'pull-filter ignore "{option}"', lines, option)
            self.assertNotIn('pull-filter ignore "dhcp-option DNS"', lines)
            self.assertNotIn('pull-filter ignore "redirect-gateway"', lines)
            self.assertNotIn('pull-filter ignore "route-gateway"', lines)
            # The volunteer (auth) profile carries the same filters.
            gw._build_profile([make_server("vpngate", "203.0.113.5")])
            volunteer = gw.profile_file.read_text("utf-8").splitlines()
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
    def setUp(self):
        self.text = (REPO / "docker-compose.yml").read_text("utf-8")

    def test_no_personal_hosts_and_empty_defaults(self):
        for leaked in ("192.168.18.57", "103.206.79.2", "labyrinth"):
            self.assertNotIn(leaked, self.text)
        for var in ("FREEVPN_WG_LAN", "FREEVPN_WG_PUBLIC", "FREEVPN_PUBLIC_URL", "FREEVPN_TOKEN"):
            self.assertIn(f'{var}: "${{{var}:-}}"', self.text, var)

    @unittest.skipIf(yaml is None, "PyYAML not installed")
    def test_hardening_options(self):
        svc = yaml.safe_load(self.text)["services"]["freevpn-gateway"]
        self.assertEqual(svc["cap_drop"], ["ALL"])
        self.assertEqual(svc["cap_add"], ["NET_ADMIN"])
        self.assertEqual(svc["security_opt"], ["no-new-privileges:true"])
        self.assertEqual(svc["pids_limit"], 512)
        self.assertNotIn("read_only", svc)
        self.assertNotIn("privileged", svc)
        self.assertEqual(svc["devices"], ["/dev/net/tun:/dev/net/tun"])
        override = yaml.safe_load((REPO / "docker-compose.override.example.yml").read_text("utf-8"))
        self.assertIn("freevpn-gateway", override["services"])
        self.assertIn("# read_only: true", (REPO / "docker-compose.override.example.yml").read_text("utf-8"))


if __name__ == "__main__":
    unittest.main()
