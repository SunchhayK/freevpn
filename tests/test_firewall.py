"""Hermetic tests for the pure ``pf`` builders in ``us_proxy.firewall``.

Nothing here executes anything: the builders only return rule text and argv
lists, and the scripts are asserted as strings.
"""

from __future__ import annotations

import re
import unittest

from us_proxy import firewall
from us_proxy.firewall import (
    ANCHOR,
    ANCHOR_PATH,
    MARKER_NAME,
    PF_CONF,
    PF_CONF_BACKUP,
    PFCTL,
    SED,
    anchor_rules,
    install_commands,
    remove_commands,
)

EXACT_RULES = (
    "pass quick on lo0 all\n"
    "pass out quick on utun4 all\n"
    "pass out quick proto udp from any port 68 to any port 67\n"
    "pass out quick proto udp from any port 67 to any port 68\n"
    "pass out quick inet from any to 10.0.0.0/8\n"
    "pass out quick inet from any to 172.16.0.0/12\n"
    "pass out quick inet from any to 192.168.0.0/16\n"
    "pass out quick inet from any to 169.254.0.0/16\n"
    "pass out quick inet from any to 224.0.0.0/4\n"
    "pass out quick inet6 from any to fe80::/10\n"
    "pass out quick inet6 from any to ff00::/8\n"
    "pass out quick inet from any to 203.0.113.7\n"
    "pass out quick inet from any to 198.51.100.9\n"
    "block return out quick inet from any to any\n"
    "block return out quick inet6 from any to any\n"
)


class ConstantsTests(unittest.TestCase):
    def test_public_constants_match_the_documented_contract(self):
        self.assertEqual(firewall.ANCHOR, "com.usproxy")
        self.assertEqual(firewall.ANCHOR_PATH, "/etc/pf.anchors/com.usproxy")
        self.assertEqual(firewall.PF_CONF, "/etc/pf.conf")
        self.assertEqual(firewall.PF_CONF_BACKUP, "/etc/pf.conf.usproxy.bak")
        self.assertEqual(firewall.PFCTL, "/sbin/pfctl")
        self.assertEqual(firewall.SED, "/usr/bin/sed")
        self.assertEqual(firewall.MARKER_NAME, "pf-was-disabled")
        self.assertEqual(
            tuple(firewall.LAN_NETS),
            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"),
        )
        self.assertEqual(firewall.MULTICAST_V4, "224.0.0.0/4")
        self.assertEqual(firewall.LINK_LOCAL_V6, "fe80::/10")
        self.assertEqual(firewall.MULTICAST_V6, "ff00::/8")


class AnchorRulesTests(unittest.TestCase):
    def test_exact_rule_text_and_order_for_the_normal_case(self):
        self.assertEqual(anchor_rules("utun4", ["203.0.113.7", "198.51.100.9"]), EXACT_RULES)

    def test_every_rule_has_a_valid_shape(self):
        # ``all`` is only valid as a bare hosts clause, so it may close the
        # ``on <if>`` passes and nothing else: ``... to <addr> all`` is what
        # made ``pfctl -f`` reject the anchor and load no rules at all.
        bare_all = re.compile(r"^pass( out)? quick on \S+ all$")
        for line in anchor_rules("utun4", ["203.0.113.7"]).splitlines():
            with self.subTest(line=line):
                if line.endswith(" all"):
                    self.assertRegex(line, bare_all)
                if " to " in line:
                    self.assertFalse(
                        line.endswith(" all"),
                        f"a destination rule must not end in ' all': {line}",
                    )

    def test_rules_end_with_a_newline_and_block_with_return(self):
        rules = anchor_rules("utun0", ["203.0.113.7"])
        self.assertTrue(rules.endswith("\n"))
        self.assertIn("block return out quick inet from any to any\n", rules)
        self.assertIn("block return out quick inet6 from any to any\n", rules)
        self.assertNotIn("block drop", rules)

    def test_lo0_and_tunnel_pass_rules_come_first(self):
        lines = anchor_rules("utun7", ["203.0.113.7"]).splitlines()
        self.assertEqual(lines[0], "pass quick on lo0 all")
        self.assertEqual(lines[1], "pass out quick on utun7 all")

    def test_loopback_is_passed_in_both_directions(self):
        # An out-only pass leaves the inbound loopback copy to the block rule,
        # which takes every localhost listener down with the kill switch.
        lines = anchor_rules("utun7", ["203.0.113.7"]).splitlines()
        self.assertNotIn("pass out quick on lo0 all", lines)
        self.assertIn("pass quick on lo0 all", lines)

    def test_lan_nets_are_injectable_and_keep_their_order(self):
        rules = anchor_rules("utun3", ["203.0.113.7"], ["192.168.50.0/24", "10.8.0.0/24"])
        lines = rules.splitlines()
        self.assertEqual(lines[4], "pass out quick inet from any to 192.168.50.0/24")
        self.assertEqual(lines[5], "pass out quick inet from any to 10.8.0.0/24")
        self.assertNotIn("10.0.0.0/8", rules)

    def test_hostname_relays_are_dropped(self):
        rules = anchor_rules(
            "utun4", ["vpn.example.com", "203.0.113.7", "relay.invalid"]
        )
        self.assertIn("pass out quick inet from any to 203.0.113.7", rules)
        self.assertNotIn("example.com", rules)
        self.assertNotIn("relay.invalid", rules)
        # Three relays went in, only the single IPv4 one produced a rule, so
        # the ruleset is one line shorter than the two-relay reference case.
        self.assertEqual(
            len(rules.splitlines()), len(EXACT_RULES.splitlines()) - 1
        )

    def test_ipv6_relays_are_dropped(self):
        rules = anchor_rules("utun4", ["2001:db8::1", "203.0.113.7"])
        self.assertNotIn("2001:db8::1", rules)
        self.assertEqual(
            [line for line in rules.splitlines() if "203.0.113.7" in line],
            ["pass out quick inet from any to 203.0.113.7"],
        )
        # The only inet6 rules are the fixed link-local and multicast ones.
        inet6 = [line for line in rules.splitlines() if "inet6" in line]
        self.assertEqual(
            inet6,
            [
                "pass out quick inet6 from any to fe80::/10",
                "pass out quick inet6 from any to ff00::/8",
                "block return out quick inet6 from any to any",
            ],
        )

    def test_bad_tunnel_interface_raises(self):
        for bad in ("", "en0", "utun", "utunX", "utun4 ", "utun4x", "UTUN4"):
            with self.subTest(tunnel_if=bad):
                with self.assertRaises(ValueError):
                    anchor_rules(bad, ["203.0.113.7"])

    def test_tunnel_interface_accepts_multi_digit_numbers(self):
        self.assertIn("pass out quick on utun12 all", anchor_rules("utun12", ["203.0.113.7"]))

    def test_no_usable_relay_raises(self):
        for relays in ([], ["vpn.example.com"], ["2001:db8::1"], ["", "not-an-ip"]):
            with self.subTest(relays=relays):
                with self.assertRaises(ValueError):
                    anchor_rules("utun4", relays)

    def test_duplicate_and_padded_relays_are_preserved_in_order(self):
        rules = anchor_rules("utun4", [" 203.0.113.7 ", "203.0.113.7"])
        relay_lines = [
            line
            for line in rules.splitlines()
            if line.startswith("pass out quick inet from any to 203.0.113.7")
        ]
        self.assertEqual(len(relay_lines), 2)

    def test_builders_are_deterministic(self):
        first = anchor_rules("utun4", ["203.0.113.7", "198.51.100.9"])
        second = anchor_rules("utun4", ["203.0.113.7", "198.51.100.9"])
        self.assertEqual(first, second)


class InstallCommandsTests(unittest.TestCase):
    def setUp(self):
        self.commands = install_commands("/tmp/anchor.conf", "/tmp/state")
        self.scripts = [argv[2] for argv in self.commands]

    def test_returns_four_bin_sh_commands(self):
        self.assertEqual(len(self.commands), 4)
        for argv in self.commands:
            self.assertEqual(argv[:2], ["/bin/sh", "-c"])
            self.assertEqual(len(argv), 3)

    def test_backup_is_guarded_by_a_test_f(self):
        script = self.scripts[0]
        self.assertIn(
            f"test -f {PF_CONF_BACKUP} || /bin/cp {PF_CONF} {PF_CONF_BACKUP}", script
        )

    def test_anchor_lines_are_guarded_by_grep_q(self):
        script = self.scripts[0]
        self.assertIn("/usr/bin/grep -q", script)
        self.assertIn(f'/usr/bin/grep -q \'anchor "{ANCHOR}"\' {PF_CONF}', script)
        self.assertIn(f"test -d /etc/pf.anchors || /bin/mkdir -p /etc/pf.anchors", script)
        self.assertIn("/tmp/anchor.conf", script)
        self.assertIn(ANCHOR_PATH, script)
        self.assertIn(f'load anchor "{ANCHOR}" from "{ANCHOR_PATH}"', script)

    def test_marker_touch_is_gated_on_pf_not_already_enabled(self):
        script = self.scripts[0]
        self.assertIn(f"{PFCTL} -s info 2>/dev/null", script)
        self.assertIn("Status: Enabled", script)
        self.assertIn(f"/usr/bin/touch /tmp/state/{MARKER_NAME}", script)

    def test_pf_enable_tolerates_already_enabled(self):
        self.assertIn(f"{PFCTL} -e 2>/dev/null; exit 0", self.scripts[2])

    def test_pf_conf_reload_captures_stderr_and_ends_with_exit_zero(self):
        script = self.scripts[1]
        self.assertTrue(script.endswith("; exit 0"))
        self.assertIn(f"{PFCTL} -f {PF_CONF} 2>&1", script)
        # ``wc -l`` stays the last command, so the count is the last output line
        # even when ``pfctl -f`` wrote a parse error ahead of it.
        self.assertIn("/usr/bin/wc -l", self.commands[-1][2])

    def test_last_command_is_the_read_only_rule_count(self):
        self.assertEqual(
            self.commands[3][2],
            f"{PFCTL} -a {ANCHOR} -s rules 2>/dev/null | /usr/bin/wc -l",
        )

    def test_every_script_except_the_count_ends_with_exit_zero(self):
        for index, script in enumerate(self.scripts):
            with self.subTest(index=index):
                if index == 3:
                    self.assertFalse(script.rstrip().endswith("exit 0"))
                else:
                    self.assertTrue(script.rstrip().endswith("exit 0"))

    def test_no_script_uses_and_and_joiners(self):
        for index, script in enumerate(self.scripts):
            with self.subTest(index=index):
                self.assertNotIn("&&", script)

    def test_paths_from_parameters_are_quoted(self):
        commands = install_commands("/tmp/my anchor/anchor.conf", "/tmp/state dir")
        script = commands[0][2]
        self.assertIn("'/tmp/my anchor/anchor.conf'", script)
        self.assertIn("'/tmp/state dir/pf-was-disabled'", script)

    def test_pfctl_override_is_honoured(self):
        commands = install_commands("/tmp/anchor.conf", "/tmp/state", pfctl="/opt/pfctl")
        self.assertIn("/opt/pfctl -f /etc/pf.conf", commands[1][2])
        self.assertIn("/opt/pfctl -e", commands[2][2])
        self.assertIn("/opt/pfctl -a com.usproxy -s rules", commands[3][2])

    def test_builder_is_deterministic(self):
        self.assertEqual(
            install_commands("/tmp/anchor.conf", "/tmp/state"),
            install_commands("/tmp/anchor.conf", "/tmp/state"),
        )


class RemoveCommandsTests(unittest.TestCase):
    def setUp(self):
        self.commands = remove_commands("/tmp/state")
        self.script = self.commands[0][2]

    def test_returns_exactly_one_command(self):
        self.assertEqual(len(self.commands), 1)
        self.assertEqual(self.commands[0][:2], ["/bin/sh", "-c"])

    def test_flushes_the_anchor_rules(self):
        self.assertIn(f"{PFCTL} -a {ANCHOR} -F rules", self.script)

    def test_deletes_both_anchored_lines_from_the_current_pf_conf(self):
        self.assertIn(f"{SED} -i ''", self.script)
        self.assertIn("'/^anchor \"com\\.usproxy\"$/d'", self.script)
        self.assertIn(
            "'/^load anchor \"com\\.usproxy\" from"
            " \"\\/etc\\/pf\\.anchors\\/com\\.usproxy\"$/d'",
            self.script,
        )
        # The file is edited in place; the one-time backup must not be replayed
        # over the pf.conf that is on disk now.
        self.assertIn(f"{SED} -i '' -e", self.script)

    def test_the_backup_is_only_the_missing_file_fallback(self):
        copy = f"/bin/cp {PF_CONF_BACKUP} {PF_CONF}"
        self.assertEqual(self.script.count(copy), 1)
        self.assertIn(
            f"if [ ! -f {PF_CONF} ]; then if [ -f {PF_CONF_BACKUP} ]; then"
            f" {copy}; fi; fi",
            self.script,
        )

    def test_patterns_are_anchored_and_scoped_to_our_anchor(self):
        expressions = re.findall(r"-e '([^']+)'", self.script)
        self.assertEqual(len(expressions), 2)
        patterns = []
        for expression in expressions:
            self.assertTrue(expression.startswith("/^"), expression)
            self.assertTrue(expression.endswith("$/d"), expression)
            patterns.append(re.compile(expression[1:-2].replace("\\/", "/")))

        def deleted(line):
            return any(pattern.match(line) for pattern in patterns)

        self.assertTrue(deleted(f'anchor "{ANCHOR}"'))
        self.assertTrue(
            deleted(f'load anchor "{ANCHOR}" from "{ANCHOR_PATH}"')
        )
        # A foreign anchor -- including one that merely starts with our name, or
        # a commented-out and indented copy -- must survive the teardown.
        for line in (
            f'anchor "{ANCHOR}.old"',
            f'anchor "{ANCHOR}" # ours',
            f'#anchor "{ANCHOR}"',
            f'  anchor "{ANCHOR}"',
            f'load anchor "{ANCHOR}" from "{ANCHOR_PATH}.bak"',
            'anchor "com.other"',
            'load anchor "com.other" from "/etc/pf.anchors/com.other"',
        ):
            self.assertFalse(deleted(line), line)

    def test_reloads_pf_conf(self):
        self.assertIn(f"{PFCTL} -f {PF_CONF};", self.script)

    def test_disables_pf_only_when_the_marker_exists(self):
        marker = f"/tmp/state/{MARKER_NAME}"
        self.assertIn(f"if [ -f {marker} ]; then {PFCTL} -d; /bin/rm -f {marker}; fi", self.script)

    def test_ends_with_exit_zero_and_has_no_and_and_joiners(self):
        self.assertTrue(self.script.rstrip().endswith("exit 0"))
        self.assertNotIn("&&", self.script)

    def test_steps_run_in_order(self):
        order = [
            self.script.index(f"-a {ANCHOR} -F rules"),
            self.script.index(f"{SED} -i ''"),
            self.script.index(f"if [ ! -f {PF_CONF} ]"),
            self.script.index(f"{PFCTL} -f {PF_CONF}"),
            self.script.index(f"if [ -f /tmp/state/{MARKER_NAME} ]"),
        ]
        self.assertEqual(order, sorted(order))

    def test_leaves_the_anchor_file_on_disk(self):
        self.assertNotIn(ANCHOR_PATH, self.script)

    def test_marker_path_is_quoted(self):
        script = remove_commands("/tmp/state dir")[0][2]
        self.assertIn("'/tmp/state dir/pf-was-disabled'", script)

    def test_pfctl_override_is_honoured(self):
        script = remove_commands("/tmp/state", pfctl="/opt/pfctl")[0][2]
        self.assertIn("/opt/pfctl -a com.usproxy -F rules", script)
        self.assertIn("/opt/pfctl -f /etc/pf.conf", script)
        self.assertIn("/opt/pfctl -d", script)


if __name__ == "__main__":
    unittest.main()
