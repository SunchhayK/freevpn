"""The one OpenVPN sanitizer, shared by the macOS backend, the root helper and the gateway.

A provider's ``.ovpn`` becomes the ``--config`` of a root OpenVPN process, so
every launch path must apply the same filter. These tests pin the bypasses an
audit found in the former backend-only copy (``--``-prefixed directives, overlong
lines, credential files for proxies) and assert the helper's embedded copy is
byte-for-byte the shared module.
"""

from __future__ import annotations

import base64
import os
import stat
import tempfile
import unittest
from pathlib import Path

from us_proxy import ovpn_sanitize, privileged_helper, vpn_backend, vpngate

CA = "CA-BLOCK"
CERT = "CERT-BLOCK"
KEY = "KEY-BLOCK"

GOOD = (
    "client\n"
    "dev tun\n"
    "proto udp\n"
    "remote 1.2.3.4 1194\n"
    "cipher AES-128-CBC\n"
    f"<ca>\n{CA}\n</ca>\n<cert>\n{CERT}\n</cert>\n<key>\n{KEY}\n</key>\n"
)

# Every line here must vanish: they run code, load code or name a file root reads.
EVIL_LINES = [
    "script-security 2",
    "--script-security 2",
    "--up /tmp/pwn.sh",
    "--DOWN /tmp/pwn.sh",
    "--route-up /tmp/pwn.sh",
    "--plugin /tmp/evil.so",
    "  --ipchange /tmp/pwn.sh",
    "up\x00/tmp/evil",
    "setenv FOO bar",
    "management 127.0.0.1 7505",
    "config /etc/passwd",
    "ca /etc/passwd",
    "tls-crypt-v2-verify /tmp/x",
    "ignore-unknown-option up",
    "http-proxy proxy.example 8080 /etc/creds",
    "remote 9.9.9.9 1194 " + "A" * 300,
    "dns-updown /tmp/evil",
]


def _load_helper_namespace() -> dict:
    ns = {"__name__": "us_proxy_helper_test"}
    exec(compile(privileged_helper.render_helper_script(), "us-proxy-helper", "exec"), ns)
    return ns


class TestSharedSanitizer(unittest.TestCase):
    def test_backend_and_gateway_use_the_shared_implementation(self):
        self.assertIs(vpn_backend.sanitize_ovpn_config, ovpn_sanitize.sanitize_ovpn_config)
        self.assertIs(vpn_backend.extract_inline_block, ovpn_sanitize.extract_inline_block)
        self.assertIs(vpn_backend.DANGEROUS_OVPN_DIRECTIVES, ovpn_sanitize.DANGEROUS_OVPN_DIRECTIVES)
        from us_proxy import linux_gateway

        self.assertIs(linux_gateway.sanitize_ovpn_config, ovpn_sanitize.sanitize_ovpn_config)

    def test_dash_prefixed_and_overlong_directives_are_dropped(self):
        dirty = GOOD + "\n".join(EVIL_LINES) + "\n"
        cleaned = ovpn_sanitize.sanitize_ovpn_config(dirty)
        lowered = cleaned.lower()
        for token in (
            "script-security",
            "/tmp/pwn.sh",
            "/tmp/evil",
            "setenv",
            "management",
            "/etc/passwd",
            "/etc/creds",
            "tls-crypt-v2-verify",
            "ignore-unknown-option",
            "dns-updown",
            "a" * 240,
            "\x00",
        ):
            self.assertNotIn(token, lowered, f"{token!r} survived the sanitizer")
        # The http-proxy credentials file is dropped but host and port stay.
        self.assertIn("http-proxy proxy.example 8080\n", cleaned)
        for keep in ("client", "dev tun", "remote 1.2.3.4 1194", "cipher AES-128-CBC"):
            self.assertIn(keep, cleaned)
        for tag in ovpn_sanitize.REQUIRED_INLINE_BLOCKS:
            self.assertTrue(ovpn_sanitize.extract_inline_block(cleaned, tag), tag)

    def test_inline_block_bodies_cannot_smuggle_directives(self):
        dirty = (
            "client\nremote 1.2.3.4 1194\n"
            "<ca>\nAAA\n</ca>\n"
            "<cert>\n" + "B" * 300 + "\n<up /tmp/x>\n</cert>\n"
            "<key>\nCCC\n</key>\n"
            "<unknown-block>\nup /tmp/pwn.sh\n</unknown-block>\n"
            '<ca">\nup /tmp/x\n</ca">\n'
        )
        cleaned = ovpn_sanitize.sanitize_ovpn_config(dirty)
        self.assertNotIn("/tmp", cleaned)
        self.assertNotIn("B" * 240, cleaned)
        self.assertNotIn("unknown-block", cleaned)
        self.assertEqual(cleaned.count("<ca>"), 1)

    def test_helper_embeds_the_shared_module_verbatim(self):
        ns = _load_helper_namespace()
        shared = Path(ovpn_sanitize.__file__).read_text(encoding="utf-8")
        body = shared[shared.index('"""', shared.index('"""') + 3) + 3 :].strip("\n")
        self.assertIn(body, privileged_helper.render_helper_script())
        self.assertEqual(ns["DANGEROUS_OVPN_DIRECTIVES"], ovpn_sanitize.DANGEROUS_OVPN_DIRECTIVES)
        self.assertEqual(ns["MAX_OVPN_LINE"], ovpn_sanitize.MAX_OVPN_LINE)

    def test_helper_and_backend_agree_on_an_adversarial_corpus(self):
        ns = _load_helper_namespace()
        corpus = [
            GOOD,
            GOOD + "\n".join(EVIL_LINES) + "\n",
            GOOD.replace("\n", "\r\n") + "--up /tmp/x\r\n",
            "<tls-auth>\nTA\n</tls-auth>\nkey-direction 1\n" + GOOD,
            "key-direction 1\n" + GOOD,
            "",
            "\n# comment\n; comment\n",
        ]
        for text in corpus:
            with self.subTest(text=text[:40]):
                self.assertEqual(
                    ns["sanitize_ovpn_config"](text),
                    ovpn_sanitize.sanitize_ovpn_config(text),
                )


class TestRootLaunchPath(unittest.TestCase):
    """What the osascript/launchd path hands to root OpenVPN."""

    def _server(self, extra: str) -> vpngate.VpnGateServer:
        text = GOOD + extra
        return vpngate.VpnGateServer(
            hostname="evil-relay",
            ip="1.2.3.4",
            score=100,
            ping=10,
            speed=8_000_000,
            country_short="US",
            config_base64=base64.b64encode(text.encode()).decode(),
        )

    def test_build_profile_strips_dash_directives_and_is_owner_only(self):
        server = self._server("--script-security 2\n--up /tmp/pwn.sh\n--plugin /tmp/evil.so\n")
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            target = backend.build_profile([server], Path(tmp) / "profile.ovpn")
            text = target.read_text("utf-8")
            mode = stat.S_IMODE(os.stat(target).st_mode)
        self.assertNotIn("script-security", text)
        self.assertNotIn("/tmp/pwn.sh", text)
        self.assertNotIn("/tmp/evil.so", text)
        self.assertIn("remote 1.2.3.4 1194", text)
        self.assertEqual(mode, 0o600, "profile.ovpn embeds the client key")

    def test_launch_argv_forces_script_security_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp)
            commands = backend._launch_commands("/usr/local/sbin/openvpn", requires_auth=True)
        submit = commands[-1]
        self.assertIn("--script-security", submit)
        self.assertEqual(submit[submit.index("--script-security") + 1], "1")
        # OpenVPN applies options in order and the LAST one wins, so the clamp
        # must follow --config: placed before it, a ``script-security 2`` line
        # inside the profile would silently override it (verified against
        # OpenVPN 2.7.9: only the trailing flag logs "'--script-security 2' or
        # higher is required").
        self.assertGreater(submit.index("--script-security"), submit.index("--config"))

    def test_helper_argv_forces_script_security_1_after_the_config(self):
        """The root helper's own OpenVPN argv obeys the same ordering rule."""
        script = privileged_helper.render_helper_script()
        start = script.index("openvpn_cmd = [")
        end = script.index("]", start)
        argv_src = script[start:end]
        self.assertIn('"--script-security",\n        "1",', argv_src)
        self.assertGreater(argv_src.index("--script-security"), argv_src.index("--config"))

    def test_line_cap_counts_utf8_bytes_and_drops_non_ascii_directives(self):
        # 130 code points of U+00E9 are 260 bytes: over OpenVPN's 256-byte line
        # buffer although well under the cap in code points.  Both the byte
        # cap and the ASCII rule have to drop it, and the helper must agree.
        ns = _load_helper_namespace()
        multibyte = "remote " + "\u00e9" * 130 + "up /tmp/x\n"
        short_non_ascii = "remote caf\u00e9.example 1194\n"
        for text in (multibyte, short_non_ascii):
            with self.subTest(text=text[:20]):
                cleaned = ovpn_sanitize.sanitize_ovpn_config(GOOD + text)
                self.assertNotIn("\u00e9", cleaned)
                self.assertNotIn("/tmp/x", cleaned)
                self.assertIn("remote 1.2.3.4 1194", cleaned)
                self.assertEqual(ns["sanitize_ovpn_config"](GOOD + text), cleaned)
        # A 250-byte ASCII line is over the cap too; a 200-byte one is kept.
        self.assertNotIn("A" * 200, ovpn_sanitize.sanitize_ovpn_config(GOOD + "remote " + "A" * 243 + "\n"))
        self.assertIn("A" * 200, ovpn_sanitize.sanitize_ovpn_config(GOOD + "remote " + "A" * 200 + "\n"))
        self.assertEqual(ovpn_sanitize.MAX_OVPN_LINE, 240)

    def test_hardening_directives_are_shared_and_put_first(self):
        ns = _load_helper_namespace()
        self.assertEqual(tuple(ns["HARDENING_DIRECTIVES"]), ovpn_sanitize.HARDENING_DIRECTIVES)
        for option in ("dhcp-option", "route-ipv6", "ifconfig-ipv6", "tun-ipv6", "setenv", "block-outside-dns"):
            self.assertIn(f'pull-filter ignore "{option}"', ovpn_sanitize.HARDENING_DIRECTIVES)
        self.assertIn("route-nopull", ovpn_sanitize.HARDENING_DIRECTIVES)
        self.assertIn("redirect-gateway def1", ovpn_sanitize.HARDENING_DIRECTIVES)
        # A tampered profile that re-accepts pushed resolvers after dropping
        # the guards gets them back, FIRST, so its accept can never match first.
        tampered = ["client", 'pull-filter accept "dhcp-option"', "redirect-gateway   def1"]
        hardened = ovpn_sanitize.harden_ovpn_lines(tampered)
        self.assertEqual(hardened[: len(ovpn_sanitize.HARDENING_DIRECTIVES)], list(ovpn_sanitize.HARDENING_DIRECTIVES))
        self.assertEqual(hardened[len(ovpn_sanitize.HARDENING_DIRECTIVES) :], ["client", 'pull-filter accept "dhcp-option"'])
        self.assertEqual(ns["harden_ovpn_lines"](tampered), hardened)


if __name__ == "__main__":
    unittest.main()
