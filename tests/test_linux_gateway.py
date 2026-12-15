"""Offline unit tests for LinuxVpnGateway, web_app, and qr.render_svg."""

from __future__ import annotations

import base64
import json
import os
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

from us_proxy import geo, latency, linux_gateway, qr, vpn_providers, web_app

SAMPLE_CA = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----"
SAMPLE_CERT = "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----"
SAMPLE_KEY = "-----BEGIN RSA PRIVATE KEY-----\nKEY\n-----END RSA PRIVATE KEY-----"
SAMPLE_OVPN = (
    "client\ndev tun\nremote 1.2.3.4 1194 udp\n"
    f"<ca>\n{SAMPLE_CA}\n</ca>\n<cert>\n{SAMPLE_CERT}\n</cert>\n<key>\n{SAMPLE_KEY}\n</key>\n"
)


#: ``iptables -S`` of a gateway that has run before: its chains and jumps exist.
INSTALLED_V4_LISTING = (
    "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n"
    "-N FREEVPN_HOME_ACCT\n-N FREEVPN_IN\n-N FREEVPN_OUT\n"
    "-A INPUT -j FREEVPN_IN\n-A OUTPUT -j FREEVPN_OUT\n"
)
INSTALLED_V6_LISTING = (
    "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n"
    "-N FREEVPN_IN6\n-N FREEVPN_OUT6\n"
    "-A INPUT -j FREEVPN_IN6\n-A OUTPUT -j FREEVPN_OUT6\n"
)


def expand_restore(tool, text):
    """A restore commit as the argv of the equivalent single commands.

    ``-A FORWARD ...`` in ``*nat`` becomes ``[tool, "-t", "nat", "-A", ...]``
    and a built-in chain's ``:FORWARD DROP`` becomes ``[tool, "-P", "FORWARD",
    "DROP"]``, so tests can assert rules the way iptables would spell them.
    """
    rules = []
    table = "filter"
    for line in text.splitlines():
        if line.startswith("*"):
            table = line[1:]
            continue
        prefix = [tool] if table == "filter" else [tool, "-t", table]
        if line.startswith(":"):
            chain, policy = line[1:].split()[:2]
            if policy != "-":
                rules.append([*prefix, "-P", chain, policy])
        elif line.startswith("-"):
            rules.append([*prefix, *line.split()])
    return rules


class FakeRunner:
    def __init__(self, pid_file: Path) -> None:
        self.pid_file = pid_file
        self.commands: list[list[str]] = []
        #: (binary, stdin text) of every ``iptables-restore``/``ip6tables-restore`` commit.
        self.restores: list[tuple[str, str]] = []
        #: Every committed rule, spelled as a single command (see ``expand_restore``).
        self.rules: list[list[str]] = []
        #: What ``<tool> -S`` answers.
        self.filter_listing = {"iptables": INSTALLED_V4_LISTING, "ip6tables": INSTALLED_V6_LISTING}
        self.key_counter = 0
        self.tun_up = False

    def clear(self) -> None:
        """Forget every command, commit and rule seen so far."""
        self.commands.clear()
        self.restores.clear()
        self.rules.clear()

    def __call__(self, argv, *, input_text=None, timeout=15.0):
        cmd = [str(x) for x in argv]
        self.commands.append(cmd)
        if cmd[0].endswith("-restore"):
            self.restores.append((cmd[0], input_text or ""))
            self.rules.extend(expand_restore(cmd[0][: -len("-restore")], input_text or ""))
        if len(cmd) == 2 and cmd[0] in self.filter_listing and cmd[1] == "-S":
            return subprocess.CompletedProcess(cmd, 0, self.filter_listing[cmd[0]], "")
        if cmd[:3] == ["ip", "-4", "route"]:
            return subprocess.CompletedProcess(cmd, 0, "default via 172.20.0.1 dev eth0\n", "")
        if cmd[:3] == ["ip", "-4", "-o"]:
            return subprocess.CompletedProcess(
                cmd, 0, "2: eth0    inet 172.20.0.2/16 brd 172.20.255.255 scope global eth0\n", ""
            )
        if cmd == ["wg", "genkey"] or cmd == ["wg", "genpsk"]:
            self.key_counter += 1
            return subprocess.CompletedProcess(cmd, 0, f"KEY{self.key_counter:040d}=\n", "")
        if cmd == ["wg", "pubkey"]:
            return subprocess.CompletedProcess(cmd, 0, f"PUB{(input_text or '').strip()[:40]}=\n", "")
        if cmd[:3] == ["wg", "show", "wg0"]:
            return subprocess.CompletedProcess(
                cmd, 0, "priv\tpub\t51820\toff\npeer\tpsk\t1.1.1.1:1234\t10.66.66.2/32\t0\t100\t200\t25\n", ""
            )
        if cmd[0] == "tailscale" and "status" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                json.dumps(
                    {
                        "BackendState": "NeedsLogin",
                        "AuthURL": "https://login.tailscale.com/a/test123",
                        "Self": {"HostName": "freevpn-gateway", "TailscaleIPs": []},
                        "Peer": {},
                    }
                ),
                "",
            )
        if cmd[0] == "tailscale" and "up" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, "", "To authenticate, visit:\n\thttps://login.tailscale.com/a/test123\n"
            )
        if cmd[:3] == ["ip", "link", "show"]:
            return subprocess.CompletedProcess(cmd, 0 if self.tun_up else 1, "", "")
        if cmd[0].endswith("openvpn"):
            self.pid_file.parent.mkdir(parents=True, exist_ok=True)
            self.pid_file.write_text("424242\n", encoding="utf-8")
            self.tun_up = True
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")


US_GEO = geo.GeoInfo(ip="198.51.100.10", country="United States", country_code="US", city="NYC")


def make_server(provider: str, ip: str, *, proto: str = "udp", sid: str = "", config: str = SAMPLE_OVPN):
    volunteer = provider.startswith("vpngate")
    return vpn_providers.VpnServer(
        id=sid or f"{provider}:{ip}",
        provider=provider,
        provider_name={"riseup": "RiseupVPN", "coopvpn": "CoopVPN"}.get(provider, "VPNGate"),
        hostname=f"{ip}.example.net",
        ip=ip,
        port=1194,
        proto=proto,
        country_code="US",
        country_name="United States",
        username="vpn" if volunteer else "",
        password="vpn" if volunteer else "",
        config_ovpn=config,
    )


def make_gateway(tmp: str, **kwargs):
    runner = FakeRunner(Path(tmp) / "openvpn" / "openvpn.pid")
    kwargs.setdefault("geo_lookup", lambda **kw: US_GEO)
    gw = linux_gateway.LinuxVpnGateway(data_dir=tmp, runner=runner, **kwargs)
    return gw, runner


def restore_commits(runner, tool):
    """Each ``<tool>-restore --noflush`` commit as argv lines prefixed with ``tool``."""
    commits = []
    for binary, text in runner.restores:
        if binary == f"{tool}-restore":
            commits.append([[tool, *line.split()] for line in text.splitlines() if line.startswith("-")])
    return commits


def chain_rules(runner, chain, *, last=False):
    """``-A <chain>`` rules across every restore commit (or only the last one)."""
    tool = "ip6tables" if chain.endswith("6") else "iptables"
    commits = restore_commits(runner, tool)
    if last:
        commits = commits[-1:]
    return [rule for commit in commits for rule in commit if rule[1] == "-A" and rule[2] == chain]


class TestQrSvg(unittest.TestCase):
    def test_render_svg_supports_wireguard_config_size(self):
        cfg = (
            "[Interface]\n"
            "PrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            "Address=10.66.66.2/32\n"
            "DNS=1.1.1.1\n"
            "MTU=1360\n"
            "[Peer]\n"
            "PublicKey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
            "Endpoint=100.125.10.57:51820\n"
            "AllowedIPs=0.0.0.0/0,::/0\n"
            "PersistentKeepalive=25\n"
        )
        matrix = qr.encode(cfg, level="L")
        svg = qr.render_svg(matrix, quiet=4)
        self.assertTrue(svg.startswith("<svg "))
        self.assertIn("<path d=", svg)
        self.assertTrue(svg.endswith("</svg>"))


class TestLinuxVpnGateway(unittest.TestCase):
    def test_bootstrap_wireguard_routing_firewall_and_connect_disconnect(self):
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "openvpn" / "openvpn.pid"
            resolv_file = Path(tmp) / "resolv.conf"
            runner = FakeRunner(pid_file)
            gw = linux_gateway.LinuxVpnGateway(
                data_dir=tmp,
                wg_port=51820,
                wg_lan_host="192.168.18.57",
                wg_public_host="103.206.79.2",
                runner=runner,
                resolv_conf_path=resolv_file,
                geo_lookup=lambda **kw: geo.GeoInfo(
                    ip="198.51.100.10", country="United States", country_code="US", city="NYC"
                ),
            )
            st = gw.bootstrap()
            self.assertTrue(st["wg_ready"])
            self.assertTrue(st["killswitch"])
            self.assertIn("nameserver 1.1.1.1", resolv_file.read_text(encoding="utf-8"))
            self.assertIn(
                ["ip", "route", "replace", "default", "via", "172.20.0.1", "dev", "eth0", "table", "100"],
                runner.commands,
            )
            self.assertIn(
                ["ip", "rule", "add", "ipproto", "udp", "dport", "53", "table", "main", "priority", "80"],
                runner.commands,
            )
            self.assertIn(
                ["ip", "rule", "add", "ipproto", "tcp", "dport", "53", "table", "main", "priority", "81"],
                runner.commands,
            )
            self.assertIn(
                ["ip", "rule", "add", "fwmark", "0x80000/0x80000", "table", "100", "priority", "90"],
                runner.commands,
            )
            self.assertIn(
                ["ip", "rule", "add", "from", "172.20.0.2", "table", "100", "priority", "100"],
                runner.commands,
            )
            self.assertIn(["iptables", "-P", "FORWARD", "DROP"], runner.rules)
            self.assertIn(["ip6tables", "-P", "FORWARD", "DROP"], runner.rules)
            self.assertIn(
                [
                    "ip6tables",
                    "-A",
                    "FORWARD",
                    "-i",
                    "tailscale0",
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "icmp6-adm-prohibited",
                ],
                runner.rules,
            )
            self.assertIn(
                ["iptables", "-A", "FORWARD", "-i", "tailscale0", "-o", "tun0", "-j", "ACCEPT"],
                runner.rules,
            )

            ts_up = gw.tailscale_up()
            self.assertTrue(ts_up["ok"])
            self.assertEqual(ts_up["ts_auth_url"], "https://login.tailscale.com/a/test123")
            self.assertTrue(ts_up["ts_auth_qr_svg"].startswith("<svg "))

            wg_cfg = gw.render_client_config()
            self.assertTrue(wg_cfg["ok"])
            self.assertEqual(wg_cfg["endpoint"], "192.168.18.57:51820")
            self.assertEqual([p["id"] for p in wg_cfg["presets"]], ["lan", "public"])
            self.assertIn("AllowedIPs=0.0.0.0/0\n", wg_cfg["config"])
            self.assertTrue(wg_cfg["qr_svg"].startswith("<svg "))

            srv = vpn_providers.VpnServer(
                id="riseup:us1",
                provider="riseup",
                provider_name="RiseupVPN",
                hostname="us1.riseup.net",
                ip="198.51.100.10",
                port=1194,
                proto="udp",
                country_code="US",
                country_name="United States",
                username="",
                password="",
                config_ovpn=SAMPLE_OVPN,
            )
            with mock.patch.object(
                vpn_providers, "fetch_all_servers", return_value=([srv], {})
            ):
                with mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                    res = gw.connect(country="US", timeout=5.0)
            self.assertTrue(res["running"])
            self.assertEqual(res["country"], "US")
            self.assertEqual(res["ip"], "198.51.100.10")
            self.assertEqual(res["tunnel_if"], "tun0")

            # Explicit disconnect restores wg0 -> eth0 passthrough even with kill switch ON
            runner.clear()
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                st_disc = gw.disconnect()
            self.assertFalse(st_disc["running"])
            self.assertTrue(st_disc["killswitch"])
            self.assertIn(
                ["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"],
                runner.rules,
            )

            # Unexpected crash (running=True, _user_disconnected=False, pid dead) keeps kill switch closed
            runner.clear()
            gw._state["running"] = True
            gw._user_disconnected = False
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                st_crash = gw.status(check_egress=False)
            self.assertFalse(st_crash["running"])
            self.assertNotIn(
                ["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"],
                runner.rules,
            )

            # Disabling kill switch after a crash restores passthrough
            runner.clear()
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                st_off = gw.set_killswitch(False)
            self.assertFalse(st_off["running"])
            self.assertFalse(st_off["killswitch"])
            self.assertIn(
                ["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"],
                runner.rules,
            )


class TestWebAppEndpoints(unittest.TestCase):
    def test_pwa_assets_and_api_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "openvpn" / "openvpn.pid"
            runner = FakeRunner(pid_file)
            gw = linux_gateway.LinuxVpnGateway(
                data_dir=tmp,
                wg_tailscale_host="100.125.10.57",
                wg_lan_host="192.168.18.57",
                runner=runner,
            )
            gw.bootstrap()
            srv = web_app.create_server(gw, host="127.0.0.1", port=0, auth_token="secret123")
            port = srv.server_address[1]
            thread = threading.Thread(
                target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            )
            thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                # Static PWA files are accessible without auth token
                with urllib.request.urlopen(f"{base}/") as resp:
                    html = resp.read().decode("utf-8")
                    self.assertIn("FreeVPN", html)
                with urllib.request.urlopen(f"{base}/manifest.json") as resp:
                    manifest = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(manifest["short_name"], "FreeVPN")

                # API rejects missing token
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{base}/api/status")
                self.assertEqual(ctx.exception.code, 401)

                # Authorized status and WireGuard config endpoints succeed
                req = urllib.request.Request(
                    f"{base}/api/status", headers={"Authorization": "Bearer secret123"}
                )
                with urllib.request.urlopen(req) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(data["ok"])
                    self.assertTrue(data["wg_ready"])
                    self.assertFalse(data["client_is_public"])
                    self.assertIsNone(data["client_protected"])

                # Without tun0 up, gateway never reports running even if PID exists
                gw._state["running"] = True
                gw._state["ip"] = "198.51.100.10"
                pid_file.parent.mkdir(parents=True, exist_ok=True)
                pid_file.write_text("42424\n", encoding="utf-8")
                with mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                    req_notun = urllib.request.Request(
                        f"{base}/api/status",
                        headers={"Authorization": "Bearer secret123"},
                    )
                    with urllib.request.urlopen(req_notun) as resp:
                        d_notun = json.loads(resp.read().decode("utf-8"))
                        self.assertFalse(d_notun["running"])

                    # With tun0 up, CF-Connecting-IP mismatch marks client_protected=False
                    gw._state["running"] = True
                    gw._state["ip"] = "47.153.119.84"
                    runner.tun_up = True
                    req_mismatch = urllib.request.Request(
                        f"{base}/api/status",
                        headers={
                            "Authorization": "Bearer secret123",
                            "CF-Connecting-IP": "103.206.79.2",
                        },
                    )
                    with urllib.request.urlopen(req_mismatch) as resp:
                        d_mis = json.loads(resp.read().decode("utf-8"))
                        self.assertTrue(d_mis["running"])
                        self.assertTrue(d_mis["client_is_public"])
                        self.assertFalse(d_mis["client_protected"])

                    req_match = urllib.request.Request(
                        f"{base}/api/status",
                        headers={
                            "Authorization": "Bearer secret123",
                            "CF-Connecting-IP": "47.153.119.84",
                        },
                    )
                    with urllib.request.urlopen(req_match) as resp:
                        d_ok = json.loads(resp.read().decode("utf-8"))
                        self.assertTrue(d_ok["running"])
                        self.assertTrue(d_ok["client_protected"])

                req_wg = urllib.request.Request(
                    f"{base}/api/wireguard/config?endpoint=192.168.18.57",
                    headers={"Authorization": "Bearer secret123"},
                )
                with urllib.request.urlopen(req_wg) as resp:
                    wg_data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(wg_data["endpoint"], "192.168.18.57:51820")
                    self.assertTrue(wg_data["qr_svg"].startswith("<svg "))
            finally:
                srv.shutdown()
                srv.server_close()


class TestQuickTunnelGateway(unittest.TestCase):
    def test_singbox_server_config_schema_and_persisted_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _runner = make_gateway(tmp)
            cfg = gw.build_singbox_server_config()
            uuid_file = Path(tmp) / "tunnel" / "uuid"
            key_file = Path(tmp) / "tunnel" / "profile_key"
            self.assertEqual(stat.S_IMODE(uuid_file.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(key_file.stat().st_mode), 0o600)
            tunnel_uuid = uuid_file.read_text(encoding="utf-8").strip()
            self.assertEqual(uuid.UUID(tunnel_uuid).version, 4)

            self.assertEqual(cfg["log"]["level"], "warn")
            dns = cfg["dns"]
            self.assertEqual(dns["final"], "cf-dns")
            self.assertEqual(dns["strategy"], "ipv4_only")
            self.assertEqual([s["tag"] for s in dns["servers"]], ["cf-dns", "quad9-dns"])
            for server in dns["servers"]:
                self.assertEqual(server["type"], "udp")
                self.assertEqual(server["routing_mark"], 0x100)

            (inbound,) = cfg["inbounds"]
            self.assertEqual(inbound["type"], "vless")
            self.assertEqual(inbound["listen"], "127.0.0.1")
            self.assertEqual(inbound["listen_port"], linux_gateway.TUNNEL_WS_PORT)
            self.assertEqual(inbound["users"][0]["uuid"], tunnel_uuid)
            self.assertEqual(
                inbound["transport"],
                {
                    "type": "ws",
                    "path": "/ws",
                    "max_early_data": 2048,
                    "early_data_header_name": "Sec-WebSocket-Protocol",
                },
            )
            (outbound,) = cfg["outbounds"]
            self.assertEqual(outbound["type"], "direct")
            self.assertEqual(outbound["routing_mark"], 0x100)
            self.assertEqual(outbound["domain_resolver"], {"server": "cf-dns", "strategy": "ipv4_only"})
            self.assertEqual(cfg["route"]["final"], "direct")
            self.assertEqual(
                cfg["route"]["default_domain_resolver"], {"server": "cf-dns", "strategy": "ipv4_only"}
            )
            raw = json.dumps(cfg)
            for deprecated in ("inet4_address", '"block"', '"address":'):
                self.assertNotIn(deprecated, raw)

            # Secrets are stable across restarts and the key is checked safely.
            gw2, _ = make_gateway(tmp)
            self.assertEqual(gw2.build_singbox_server_config()["inbounds"][0]["users"][0]["uuid"], tunnel_uuid)
            key = key_file.read_text(encoding="utf-8").strip()
            self.assertTrue(gw2.verify_profile_key(key))
            self.assertFalse(gw2.verify_profile_key("wrong"))
            self.assertFalse(gw2.verify_profile_key(""))

    def test_bootstrap_is_hermetic_and_tailscale_is_opt_in(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FREEVPN_ENABLE_TAILSCALE", None)
            gw, runner = make_gateway(tmp)
            st = gw.bootstrap()
            self.assertTrue(st["tunnel_ready"])
            self.assertFalse(st["tunnel_connected"])
            self.assertEqual(st["tunnel_ws_port"], 10808)
            self.assertTrue((Path(tmp) / "tunnel" / "singbox-server.json").is_file())
            self.assertFalse(any("sing-box" in c[0] or "tailscaled" in c[0] for c in runner.commands))
            self.assertIsNone(gw._watchdog_thread)

            self.assertFalse(gw._tailscale_enabled())
            os.environ["FREEVPN_ENABLE_TAILSCALE"] = "TRUE"
            self.assertTrue(gw._tailscale_enabled())
            os.environ["FREEVPN_ENABLE_TAILSCALE"] = "0"
            self.assertFalse(gw._tailscale_enabled())
            (Path(tmp) / "tailscale" / "tailscaled.state").write_text("{}", encoding="utf-8")
            self.assertTrue(gw._tailscale_enabled())
            gw_off, _ = make_gateway(tmp, enable_tailscale=False)
            self.assertFalse(gw_off._tailscale_enabled())
            # Manual tailscale_up still works on demand.
            self.assertTrue(gw.tailscale_up()["ts_auth_url"].startswith("https://login.tailscale.com/"))

    def test_fwmark_rule_and_output_killswitch_across_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            eth_accept = ["iptables", "-A", "FREEVPN_OUT", "-m", "mark", "--mark", "0x100/0x100", "-o", "eth0", "-j", "ACCEPT"]
            reject4 = [
                "iptables", "-A", "FREEVPN_OUT", "-m", "mark", "--mark", "0x100/0x100",
                "-j", "REJECT", "--reject-with", "icmp-net-prohibited",
            ]

            gw.bootstrap()
            self.assertIn(["ip", "rule", "add", "fwmark", "0x100/0x100", "table", "main", "priority", "85"], runner.commands)
            self.assertIn(["ip", "rule", "del", "fwmark", "0x100/0x100", "table", "main"], runner.commands)
            # The chain is created, flushed, refilled and jumped to in one
            # iptables-restore commit; nothing touches it command by command.
            for tool, chain in (("iptables", "FREEVPN_OUT"), ("ip6tables", "FREEVPN_OUT6")):
                # One whole-table listing is the verdict on the jump; no -C probes.
                self.assertIn([tool, "-S"], runner.commands)
                self.assertNotIn([tool, "-C", "OUTPUT", "-j", chain], runner.commands)
                self.assertNotIn([tool, "-N", chain], runner.commands)
                self.assertNotIn([tool, "-F", chain], runner.commands)
                text = [t for b, t in runner.restores if b == f"{tool}-restore"][-1]
                self.assertIn(f":{chain} - [0:0]\n", text)
                self.assertIn(f"-F {chain}\n", text)
                self.assertIn(f"-I OUTPUT 1 -j {chain}\n", text)
            out4 = chain_rules(runner, "FREEVPN_OUT")
            self.assertIn(eth_accept, out4)
            # Passthrough: eth0 is allowed, then everything else is still rejected.
            self.assertEqual(out4[-1], reject4)
            self.assertLess(out4.index(eth_accept), out4.index(reject4))
            self.assertIn(
                ["iptables", "-A", "FREEVPN_OUT", "-m", "mark", "--mark", "0x100/0x100", "-o", "tun0", "-j", "ACCEPT"], out4
            )
            # Marked traffic never gets a loopback pass; lo and private
            # destinations are rejected ahead of every ACCEPT (see test_gateway_hardening).
            self.assertFalse([c for c in out4 if "lo" in c and c[-1] == "ACCEPT"])
            self.assertEqual(
                chain_rules(runner, "FREEVPN_OUT6"),
                [
                    [
                        "ip6tables", "-A", "FREEVPN_OUT6", "-m", "mark", "--mark", "0x100/0x100",
                        "-j", "REJECT", "--reject-with", "icmp6-adm-prohibited",
                    ],
                ],
            )

            # Connected: marked traffic may only use tun0.
            runner.commands.clear()
            with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([make_server("riseup", "198.51.100.10")], {})):
                with mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                    self.assertTrue(gw.connect(country="US", timeout=5.0)["running"])
            final4 = chain_rules(runner, "FREEVPN_OUT", last=True)
            self.assertEqual(final4[-1], reject4)
            self.assertNotIn(eth_accept, final4)

            # Explicit disconnect: passthrough again.
            runner.commands.clear()
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                gw.disconnect()
            self.assertIn(eth_accept, chain_rules(runner, "FREEVPN_OUT", last=True))

            # Unexpected crash with kill switch ON: blocked.
            runner.commands.clear()
            gw._state["running"] = True
            gw._user_disconnected = False
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                gw.status(check_egress=False)
            self.assertEqual(chain_rules(runner, "FREEVPN_OUT", last=True)[-1], reject4)
            self.assertNotIn(eth_accept, chain_rules(runner, "FREEVPN_OUT", last=True))

            # Kill switch OFF after the crash: passthrough.
            runner.commands.clear()
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                gw.set_killswitch(False)
            self.assertIn(eth_accept, chain_rules(runner, "FREEVPN_OUT", last=True))

    def test_render_tunnel_client_config_https_and_lan(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp, wg_lan_host="192.168.18.57")
            tunnel_uuid = gw.build_singbox_server_config()["inbounds"][0]["users"][0]["uuid"]
            key = (Path(tmp) / "tunnel" / "profile_key").read_text(encoding="utf-8").strip()

            cfg = gw.render_tunnel_client_config("https://vpn.example.com/")
            self.assertEqual(cfg["origin"], "https://vpn.example.com")
            self.assertFalse(cfg["is_lan"])
            self.assertTrue(cfg["tls"])
            uri = cfg["vless_uri"]
            self.assertEqual(
                uri,
                f"vless://{tunnel_uuid}@vpn.example.com:443?encryption=none&security=tls"
                "&sni=vpn.example.com&alpn=http%2F1.1&type=ws&host=vpn.example.com"
                "&path=%2Fws%3Fed%3D2048#FreeVPN",
            )
            self.assertLess(len(uri), 240)
            self.assertTrue(cfg["qr_svg"].startswith("<svg "))
            self.assertEqual(cfg["sub_url"], f"https://vpn.example.com/api/tunnel/sub?key={key}")
            self.assertEqual(cfg["singbox_profile_url"], f"https://vpn.example.com/api/tunnel/singbox.json?key={key}")
            self.assertEqual(cfg["deep_links"]["hiddify"], f"hiddify://import/{cfg['sub_url']}#FreeVPN")
            self.assertEqual(cfg["deep_links"]["streisand"], f"streisand://import/{cfg['sub_url']}")
            self.assertEqual(
                cfg["deep_links"]["singbox"],
                "sing-box://import-remote-profile?url="
                + urllib.parse.quote(cfg["singbox_profile_url"], safe="")
                + "#FreeVPN",
            )

            lan = gw.render_tunnel_client_config()
            self.assertEqual(lan["origin"], "http://192.168.18.57:8787")
            self.assertTrue(lan["is_lan"])
            self.assertIn(
                "@192.168.18.57:8787?encryption=none&security=none&type=ws&host=192.168.18.57&",
                lan["vless_uri"],
            )
            self.assertNotIn("sni=", lan["vless_uri"])
            self.assertTrue(lan["qr_svg"].startswith("<svg "))

            gw_pub, _ = make_gateway(tmp, public_url="https://edge.example.org/")
            self.assertEqual(gw_pub.render_tunnel_client_config()["origin"], "https://edge.example.org")
            self.assertTrue(gw_pub.render_tunnel_client_config("http://freevpn.local:8787")["is_lan"])

    def test_render_singbox_client_json_domain_and_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp, wg_lan_host="192.168.18.57")
            cfg = gw.render_singbox_client_json("https://vpn.example.com")
            (tun,) = cfg["inbounds"]
            self.assertEqual(tun["type"], "tun")
            self.assertEqual(tun["address"], ["172.19.0.1/30"])
            self.assertEqual((tun["mtu"], tun["auto_route"], tun["strict_route"], tun["stack"]), (1400, True, True, "system"))
            dns = cfg["dns"]
            self.assertEqual(dns["final"], "dns-proxy")
            self.assertEqual(dns["strategy"], "ipv4_only")
            servers = {s["tag"]: s for s in dns["servers"]}
            self.assertEqual(servers["dns-direct"], {"type": "udp", "tag": "dns-direct", "server": "1.1.1.1", "server_port": 53})
            self.assertEqual(servers["dns-proxy"]["type"], "https")
            self.assertEqual(servers["dns-proxy"]["detour"], "freevpn")
            self.assertEqual(dns["rules"], [{"domain": ["vpn.example.com"], "action": "route", "server": "dns-direct"}])
            vless = cfg["outbounds"][0]
            self.assertEqual((vless["type"], vless["tag"], vless["server"], vless["server_port"]), ("vless", "freevpn", "vpn.example.com", 443))
            self.assertEqual(vless["tls"], {"enabled": True, "server_name": "vpn.example.com", "alpn": ["http/1.1"]})
            self.assertEqual(vless["transport"]["path"], "/ws")
            self.assertEqual(vless["transport"]["headers"], {"Host": "vpn.example.com"})
            self.assertEqual(vless["transport"]["max_early_data"], 2048)
            self.assertEqual(vless["domain_resolver"], {"server": "dns-direct", "strategy": "ipv4_only"})
            self.assertEqual(cfg["outbounds"][1], {"type": "direct", "tag": "direct"})
            route = cfg["route"]
            self.assertEqual(route["rules"][:3], [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"ip_is_private": True, "action": "route", "outbound": "direct"},
            ])
            self.assertIn({"domain": ["vpn.example.com"], "action": "route", "outbound": "direct"}, route["rules"])
            self.assertEqual(route["final"], "freevpn")
            self.assertTrue(route["auto_detect_interface"])
            self.assertEqual(route["default_domain_resolver"], {"server": "dns-direct", "strategy": "ipv4_only"})
            self.assertNotIn("inet4_address", json.dumps(cfg))

            ip_cfg = gw.render_singbox_client_json("http://203.0.113.7:8787")
            self.assertNotIn("tls", ip_cfg["outbounds"][0])
            self.assertEqual(ip_cfg["outbounds"][0]["server_port"], 8787)
            self.assertNotIn("rules", ip_cfg["dns"])
            self.assertIn({"ip_cidr": ["203.0.113.7/32"], "action": "route", "outbound": "direct"}, ip_cfg["route"]["rules"])
            self.assertFalse(any("domain" in r for r in ip_cfg["route"]["rules"]))


class TestDirectOvpn(unittest.TestCase):
    def test_auto_prefers_cert_only_provider_without_login(self):
        servers = [
            make_server("vpngate", "203.0.113.1"),
            make_server("riseup", "198.51.100.1"),
            make_server("riseup", "198.51.100.2"),
            make_server("riseup", "198.51.100.3"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=(servers, {})) as fetch:
                res = gw.render_direct_ovpn(country="us")
            fetch.assert_called_once_with(country="US", provider=None)
            self.assertTrue(res["ok"])
            self.assertEqual(res["provider"], "riseup")
            self.assertFalse(res["requires_login"])
            self.assertEqual((res["username"], res["password"]), ("", ""))
            self.assertEqual(res["filename"], "freevpn-us.ovpn")
            self.assertEqual(res["remotes"], 3)
            cfg = res["config"]
            self.assertNotIn("auth-user-pass", cfg)
            for directive in ("client", "dev tun", "nobind", "persist-key", "persist-tun", "ping 5",
                              "ping-restart 20", "connect-timeout 10", "dhcp-option DNS 1.1.1.1"):
                self.assertIn(directive + "\n", cfg)
            self.assertIn("remote 198.51.100.1 1194 udp\n", cfg)
            self.assertIn("remote 198.51.100.3 1194 udp\n", cfg)
            self.assertNotIn("203.0.113.1", cfg)
            self.assertIn("<ca>", cfg)
            self.assertIn("<key>", cfg)

    def test_vpngate_uses_bare_auth_user_pass(self):
        servers = [make_server("vpngate", "203.0.113.1"), make_server("vpngate", "203.0.113.2")]
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=(servers, {})):
                res = gw.render_direct_ovpn(country="US", provider="vpngate")
                missing = gw.render_direct_ovpn(country="US", server_id="nope")
            self.assertTrue(res["ok"])
            self.assertTrue(res["requires_login"])
            self.assertEqual((res["username"], res["password"]), ("vpn", "vpn"))
            lines = res["config"].splitlines()
            self.assertIn("auth-user-pass", lines)
            self.assertNotIn("<auth-user-pass>", res["config"])
            self.assertEqual(res["remotes"], 2)
            self.assertFalse(missing["ok"])


def make_vpnbook_server(ip: str, port: int = 443, proto: str = "tcp", password: str = "94ewr2x"):
    config = (
        "client\ndev tun\n"
        f"proto {proto}\nremote {ip} {port}\n"
        "auth-user-pass\ncipher AES-256-GCM\nauth SHA256\n"
        "data-ciphers AES-256-GCM:AES-128-GCM\n"
        f"<ca>\n{SAMPLE_CA}\n</ca>\n<cert>\n{SAMPLE_CERT}\n</cert>\n<key>\n{SAMPLE_KEY}\n</key>\n"
    )
    return vpn_providers.VpnServer(
        id=f"vpnbook:{ip}:{port}:{proto}",
        provider="vpnbook",
        provider_name="VPNBook",
        hostname="us16.vpnbook.com",
        ip=ip,
        port=port,
        proto=proto,
        country_code="US",
        country_name="United States",
        username="vpnbook",
        password=password,
        config_ovpn=config,
    )


class TestVpnBookGatewayProfiles(unittest.TestCase):
    def test_build_profile_keeps_modern_ciphers_and_writes_creds(self):
        servers = [
            make_vpnbook_server("147.135.15.16", 443, "tcp"),
            make_vpnbook_server("147.135.15.16", 25000, "udp"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            primary, requires_auth = gw._build_profile(servers)
            self.assertEqual(primary.provider, "vpnbook")
            self.assertTrue(requires_auth)
            lines = gw.profile_file.read_text("utf-8").splitlines()
            self.assertIn("remote 147.135.15.16 443 tcp", lines)
            self.assertIn("remote 147.135.15.16 25000 udp", lines)
            self.assertIn("cipher AES-256-GCM", lines)
            self.assertIn("auth SHA256", lines)
            self.assertIn("data-ciphers AES-256-GCM:AES-128-GCM", lines)
            for legacy in ("cipher AES-128-CBC", "auth SHA1", "data-ciphers AES-128-CBC", "tun-mtu 1400"):
                self.assertNotIn(legacy, lines)
            self.assertEqual(gw.creds_file.read_text("utf-8"), "vpnbook\n94ewr2x\n")
            self.assertEqual(stat.S_IMODE(gw.creds_file.stat().st_mode), 0o600)

    def test_direct_ovpn_requires_vpnbook_login(self):
        servers = [
            make_vpnbook_server("147.135.15.16", 443, "tcp"),
            make_vpnbook_server("147.135.37.178", 443, "tcp"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=(servers, {})):
                res = gw.render_direct_ovpn(country="US", provider="vpnbook")
            self.assertTrue(res["ok"])
            self.assertEqual(res["provider"], "vpnbook")
            self.assertTrue(res["requires_login"])
            self.assertEqual((res["username"], res["password"]), ("vpnbook", "94ewr2x"))
            lines = res["config"].splitlines()
            self.assertIn("auth-user-pass", lines)
            self.assertIn("cipher AES-256-GCM", lines)
            self.assertIn("data-ciphers AES-256-GCM:AES-128-GCM", lines)
            self.assertNotIn("data-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC", lines)
            self.assertEqual(res["remotes"], 2)


class TestFailoverAndAsync(unittest.TestCase):
    def test_order_candidates_and_diverse_batches(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            vg1 = make_server("vpngate", "203.0.113.1")
            vg2 = make_server("vpngate-mirror", "203.0.113.2")
            coop = make_server("coopvpn", "192.0.2.9")
            rise_bad = make_server("riseup", "198.51.100.1")
            rise_ok = make_server("riseup", "198.51.100.2")
            servers = [vg1, vg2, coop, rise_bad, rise_ok]

            auto = gw._order_candidates(servers, {"198.51.100.1"}, provider_explicit=False)
            self.assertEqual(auto, [rise_ok, coop, vg1, vg2, rise_bad])
            explicit = gw._order_candidates(servers, {"203.0.113.1"}, provider_explicit=True)
            self.assertEqual(explicit, [vg2, coop, rise_bad, rise_ok, vg1])

            batches = gw._candidate_batches(auto)
            self.assertEqual([b[0].provider for b in batches], ["riseup", "coopvpn", "vpngate"])
            single = [make_server("riseup", f"198.51.100.{i}") for i in range(10)]
            starts = [b[0].ip for b in gw._candidate_batches(single)]
            self.assertEqual(starts, ["198.51.100.0", "198.51.100.4", "198.51.100.8"])

    def test_connect_async_and_rotate_async_return_immediately(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw.bootstrap()
            gate = threading.Event()
            srv = make_server("riseup", "198.51.100.10")

            def slow_fetch(**kwargs):
                gate.wait(5)
                return [srv], {}

            with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=slow_fetch), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                    mock.patch.object(gw, "_stop_openvpn_process"):
                snap = gw.connect_async(country="us")
                self.assertTrue(snap["connecting"])
                self.assertFalse(snap["running"])
                self.assertEqual(snap["country"], "US")
                self.assertIn("United States", snap["status_detail"])
                # A second request while one is in flight does not start another.
                again = gw.connect_async(country="DE")
                self.assertTrue(again["connecting"])
                self.assertEqual(again["country"], "US")
                gate.set()
                gw._async_thread.join(5)
                st = gw.status()
                self.assertTrue(st["running"])
                self.assertFalse(st["connecting"])

                snap = gw.rotate_async()
                self.assertTrue(snap["connecting"])
                gw._async_thread.join(5)
                st = gw.status()
                self.assertTrue(st["running"])
                self.assertEqual(st["country"], "US")


class TestWatchdog(unittest.TestCase):
    def _connected_gateway(self, tmp):
        gw, runner = make_gateway(tmp)
        gw.bootstrap()
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([make_server("riseup", "198.51.100.10")], {})):
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                self.assertTrue(gw.connect(country="US", timeout=5.0)["running"])
        return gw, runner

    def test_failover_on_crash_respects_user_disconnect_and_retry_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected_gateway(tmp)
            seen = {}

            def fake_connect(**kwargs):
                seen.update(kwargs)
                seen["armed"] = gw._wd_reconnecting
                return gw.status()

            runner.tun_up = False
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False), \
                    mock.patch.object(gw, "connect", side_effect=fake_connect) as conn:
                self.assertEqual(gw._watchdog_tick(), "reconnect")
                conn.assert_called_once()
                self.assertEqual(seen["country"], "US")
                self.assertEqual(seen["index"], 1)
                self.assertTrue(seen["armed"])
                self.assertFalse(gw._wd_reconnecting)
                self.assertIn("198.51.100.10", gw._state["bad_servers"])
                self.assertEqual(gw._wd_retries, 1)

                conn.reset_mock()
                gw._wd_retries = linux_gateway.WATCHDOG_MAX_RETRIES
                self.assertEqual(gw._watchdog_tick(), "gave_up")
                conn.assert_not_called()
                self.assertIn("automatic reconnects failed", gw._state["error"])

                gw._wd_retries = 0
                gw._user_disconnected = True
                self.assertEqual(gw._watchdog_tick(), "idle")
                conn.assert_not_called()

    def test_watchdog_reconnect_keeps_killswitch_armed(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected_gateway(tmp)
            runner.tun_up = False
            with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([], {})), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                self.assertEqual(gw._watchdog_tick(), "reconnect")
            self.assertFalse(gw._user_disconnected)
            self.assertFalse(gw.status()["running"])

    def test_stalled_tunnel_rotates_after_two_failed_probes(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected_gateway(tmp)
            runner.tun_up = True
            gw._egress_probe = lambda: None
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                    mock.patch.object(linux_gateway, "_read_sys_net_bytes", return_value=(5000, 100)), \
                    mock.patch.object(gw, "connect", return_value={}) as conn:
                self.assertEqual(gw._watchdog_tick(), "healthy")  # RX grew
                gw._wd_last_rx_change -= linux_gateway.WATCHDOG_PROBE_INTERVAL + 1
                self.assertEqual(gw._watchdog_tick(), "probe_failed")
                gw._wd_last_rx_change -= linux_gateway.WATCHDOG_PROBE_INTERVAL + 1
                self.assertEqual(gw._watchdog_tick(), "reconnect")
                conn.assert_called_once()

                conn.reset_mock()
                gw._egress_probe = lambda: US_GEO
                gw._wd_last_rx_change -= linux_gateway.WATCHDOG_PROBE_INTERVAL + 1
                self.assertEqual(gw._watchdog_tick(), "healthy")
                self.assertEqual((gw._wd_retries, gw._wd_probe_failures), (0, 0))
                conn.assert_not_called()


class LatencyTable:
    """Injected gateway prober: ``{ip: rtt_ms | False}``; records source IPs."""

    def __init__(self, table):
        self.table = table
        self.calls = []

    def __call__(self, ip, port, proto, *, timeout, source_ip, has_tls_key):
        self.calls.append((ip, source_ip))
        value = self.table.get(ip)
        if value is False:
            return latency.ProbeResult(ip, port, proto, False, None, time.time())
        return latency.ProbeResult(ip, port, proto, True, value, time.time())


def fake_fetch(servers):
    def _fetch(country=None, provider=None, limit=None, timeout=None, use_cache=True):
        rows = [
            s for s in servers
            if (country is None or s.country_code == country) and (provider is None or s.provider == provider)
        ]
        return rows, {}
    return _fetch


class TestLatencyRouting(unittest.TestCase):
    def _gateway(self, tmp, table):
        prober = LatencyTable(table)
        gw, runner = make_gateway(tmp, prober=prober)
        gw.bootstrap()
        # Skip the real SIGTERM/3s wait for the fake pid between attempts.
        gw._stop_openvpn_process = lambda: None
        return gw, runner, prober

    def test_auto_connect_picks_lowest_latency_provider(self):
        servers = [
            make_server("riseup", "198.51.100.1"),
            make_server("coopvpn", "192.0.2.1"),
            make_server("vpngate", "203.0.113.1"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            gw, _runner, prober = self._gateway(tmp, {"198.51.100.1": 60, "192.0.2.1": 45, "203.0.113.1": 12})
            with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=fake_fetch(servers)), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                st = gw.connect(country="US", timeout=5.0)
                self.assertTrue(st["running"])
                self.assertEqual(st["provider"], "vpngate")
                self.assertEqual((st["ping_ms"], st["measured_ping_ms"]), (12, 12))
                self.assertTrue(st["auto_provider"])
                self.assertEqual(st["requested_provider"], "")
                self.assertTrue(prober.calls)
                self.assertTrue(all(src == "172.20.0.2" for _ip, src in prober.calls))

                prober.table["203.0.113.1"] = False  # VPNGate goes dark: CoopVPN is next fastest
                gw._latency_cache.clear()
                st = gw.connect(country="US", provider="auto", timeout=5.0)
                self.assertEqual(st["provider"], "coopvpn")
                self.assertEqual(st["ping_ms"], 45)

    def test_auto_rotate_cycles_across_providers_and_wraps(self):
        servers = [
            make_server("riseup", "198.51.100.1"),
            make_server("vpngate", "203.0.113.1"),
            make_server("coopvpn", "192.0.2.1"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            gw, _runner, _prober = self._gateway(tmp, {"192.0.2.1": 20, "198.51.100.1": 30, "203.0.113.1": 40})
            with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=fake_fetch(servers)), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                seen = [gw.connect(country="US", timeout=5.0)["provider"]]
                for _ in range(4):
                    st = gw.rotate()
                    self.assertTrue(st["running"])
                    self.assertTrue(st["auto_provider"])
                    seen.append(st["provider"])
        self.assertEqual(seen, ["coopvpn", "riseup", "vpngate", "coopvpn", "riseup"])

    def test_pinned_provider_rotate_stays_on_provider(self):
        servers = [
            make_server("coopvpn", "192.0.2.1"),
            make_server("riseup", "198.51.100.1"),
            make_server("riseup", "198.51.100.2"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            gw, _runner, _prober = self._gateway(tmp, {"192.0.2.1": 5, "198.51.100.1": 20, "198.51.100.2": 30})
            with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=fake_fetch(servers)), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                st = gw.connect(country="US", provider="riseup", timeout=5.0)
                self.assertEqual((st["provider"], st["server"]), ("riseup", "198.51.100.1"))
                self.assertFalse(st["auto_provider"])
                self.assertEqual(st["requested_provider"], "riseup")
                relays = [st["server"]]
                for _ in range(2):
                    st = gw.rotate()
                    self.assertEqual(st["provider"], "riseup")
                    relays.append(st["server"])
                self.assertEqual(relays, ["198.51.100.1", "198.51.100.2", "198.51.100.1"])
                # Switching back to Auto through rotate(provider="auto") picks the fastest overall.
                self.assertEqual(gw.rotate(provider="auto")["provider"], "coopvpn")

            # The requested mode survives a gateway restart.
            gw._requested_provider = "riseup"
            gw._state["requested_provider"] = "riseup"
            gw._save_state()
            again, _ = make_gateway(tmp)
            st = again.status()
            self.assertEqual(st["requested_provider"], "riseup")
            self.assertFalse(st["auto_provider"])

    def test_probe_and_servers_endpoints_rank_by_latency(self):
        us = [
            make_server("riseup", "198.51.100.1"),
            make_server("coopvpn", "192.0.2.1"),
            make_server("vpngate", "203.0.113.1"),
            make_server("vpngate", "203.0.113.2"),
        ]
        de = make_server("riseup", "198.51.100.50")
        de.country_code, de.country_name = "DE", "Germany"
        table = {"198.51.100.1": 31, "192.0.2.1": 22, "203.0.113.1": 58, "203.0.113.2": False, "198.51.100.50": 70}
        with tempfile.TemporaryDirectory() as tmp:
            gw, _runner, prober = self._gateway(tmp, table)
            srv = web_app.create_server(gw, host="127.0.0.1", port=0, auth_token="secret123")
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            threading.Thread(
                target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            ).start()
            hdrs = {"Authorization": "Bearer secret123", "Content-Type": "application/json"}

            def call(path, body=None):
                data = json.dumps(body).encode() if body is not None else None
                req = urllib.request.Request(base + path, data=data, headers=hdrs, method="POST" if body is not None else "GET")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return json.loads(resp.read())

            try:
                with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=fake_fetch(us + [de])):
                    listed = call("/api/servers?country=US&probe=1")
                    self.assertEqual([p["id"] for p in listed["providers"]], ["coopvpn", "riseup", "vpngate"])
                    self.assertEqual([s["ip"] for s in listed["servers"]], ["192.0.2.1", "198.51.100.1", "203.0.113.1", "203.0.113.2"])
                    self.assertEqual(listed["servers"][0]["measured_ping_ms"], 22)
                    self.assertEqual(listed["servers"][0]["ping_ms"], 22)
                    self.assertFalse(listed["servers"][-1]["reachable"])

                    prober.calls.clear()
                    single = call("/api/probe", {"country": "us"})
                    self.assertTrue(single["ok"])
                    self.assertEqual(single["best_provider"], "coopvpn")
                    self.assertEqual(single["best_ping_ms"], 22)
                    self.assertEqual(len(prober.calls), 4)  # force=True by default re-measures

                    multi = call("/api/probe", {"countries": ["US", "DE", "bogus!"]})
                    self.assertTrue(multi["ok"])
                    self.assertEqual(multi["probed_countries"], ["US", "DE"])
                    rows = {c["code"]: c for c in multi["countries"]}
                    self.assertEqual(rows["US"]["best_provider"], "coopvpn")
                    self.assertEqual(rows["US"]["best_ping_ms"], 22)
                    self.assertTrue(rows["US"]["latency_measured"])
                    self.assertEqual(rows["US"]["providers"], ["coopvpn", "riseup", "vpngate"])
                    self.assertEqual(rows["DE"]["best_ping_ms"], 70)

                    unprobed = call("/api/servers?country=US")
                    self.assertEqual(unprobed["servers"][0]["ip"], "192.0.2.1")  # cached RTTs still rank

                    st = call("/api/status")
                    self.assertTrue(st["auto_provider"])
                    self.assertEqual(st["requested_provider"], "")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_rotate_endpoint_passes_provider_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _runner = make_gateway(tmp)
            gw.bootstrap()
            srv = web_app.create_server(gw, host="127.0.0.1", port=0, auth_token="t")
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            threading.Thread(
                target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
            ).start()
            hdrs = {"Authorization": "Bearer t", "Content-Type": "application/json"}
            snap = gw.status()
            try:
                with mock.patch.object(gw, "rotate", return_value=snap) as rot:
                    for body in ({}, {"provider": "auto"}, {"provider": "riseup"}):
                        req = urllib.request.Request(base + "/api/rotate", data=json.dumps(body).encode(), headers=hdrs, method="POST")
                        urllib.request.urlopen(req, timeout=5).read()
                self.assertEqual([c.kwargs["provider"] for c in rot.call_args_list], [None, "auto", "riseup"])
            finally:
                srv.shutdown()
                srv.server_close()


class FakeSingBox:
    """Loopback stand-in for sing-box's VLESS/WS inbound: 101 + echo."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.request_head = b""
        self.early = b""
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        try:
            conn, _ = self.sock.accept()
        except OSError:  # closed by a test that never opened /ws
            return
        with conn:
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            self.request_head, self.early = buf.split(b"\r\n\r\n", 1)
            conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            if self.early:
                conn.sendall(b"ECHO:" + self.early)
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(b"ECHO:" + data)

    def close(self) -> None:
        self.sock.close()


def recv_until(sock: socket.socket, marker: bytes, timeout: float = 5.0) -> bytes:
    sock.settimeout(timeout)
    buf = b""
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


WS_CLOSE = b"\x88\x02\x03\xe8"  # server->client close frame, status 1000
WS_PONG = b"\x8a\x00"  # server->client pong (sing-box answers pings for anyone)


def vless_header(user_id: bytes, port: int = 443, host: bytes = b"\x01\x01\x01\x01") -> bytes:
    """VLESS request header: version, user id, no addons, TCP, port, IPv4 address."""
    return b"\x00" + user_id + b"\x00" + b"\x01" + port.to_bytes(2, "big") + b"\x01" + host


def ws_frame(payload: bytes, opcode: int = 0x2, mask: bytes = b"\x00\x00\x00\x00", fin: bool = True) -> bytes:
    """A masked client->server frame (RFC 6455); a zero mask leaves the payload readable."""
    first = (0x80 if fin else 0) | opcode
    n = len(payload)
    if n < 126:
        length = bytes([0x80 | n])
    elif n < 65536:
        length = b"\xfe" + n.to_bytes(2, "big")
    else:
        length = b"\xff" + n.to_bytes(8, "big")
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes([first]) + length + mask + masked


class TestTunnelWebEndpoints(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.fake_sb = FakeSingBox()
        self.gw, self.runner = make_gateway(self._tmp.name, wg_lan_host="192.168.18.57", tunnel_ws_port=self.fake_sb.port)
        self.gw.bootstrap()
        # vpn.example.com stands for the operator's public name; other Host
        # values are refused (DNS-rebinding guard), so it must be allowlisted.
        self.srv = web_app.create_server(
            self.gw, host="127.0.0.1", port=0, auth_token="secret123", allowed_hosts=("vpn.example.com",)
        )
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(
            target=self.srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.fake_sb.close()
        self._tmp.cleanup()

    def _get(self, path, headers=None, auth=True):
        hdrs = dict(headers or {})
        if auth:
            hdrs["Authorization"] = "Bearer secret123"
        return urllib.request.urlopen(urllib.request.Request(self.base + path, headers=hdrs), timeout=5)

    def test_ws_upgrade_is_spliced_to_singbox(self):
        # The phone's VLESS header rides in the upgrade request as early data
        # (base64url in Sec-WebSocket-Protocol, as sing-box reads it); the
        # gateway checks the user id there and counts the phone on the 101.
        early = base64.urlsafe_b64encode(vless_header(uuid.UUID(self.gw.tunnel_uuid()).bytes)).rstrip(b"=")
        hello, ping = ws_frame(b"HELLO"), ws_frame(b"PING", mask=b"\x01\x02\x03\x04")
        client = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            # Early payload in the same segment as the headers must not be lost.
            client.sendall(
                b"GET /ws?ed=2048 HTTP/1.1\r\nHost: vpn.example.com\r\nUpgrade: websocket\r\n"
                b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: " + early + b"\r\n"
                b"X-Secret: drop-me\r\n\r\n" + hello
            )
            resp = recv_until(client, b"ECHO:" + hello)
            self.assertTrue(resp.startswith(b"HTTP/1.1 101 Switching Protocols"))
            self.assertIn(b"ECHO:" + hello, resp)
            client.sendall(ping)
            self.assertIn(b"ECHO:" + ping, recv_until(client, b"ECHO:" + ping))

            head = self.fake_sb.request_head.decode("latin-1")
            self.assertTrue(head.startswith("GET /ws?ed=2048 HTTP/1.1\r\n"))
            for line in ("Host: vpn.example.com", "Upgrade: websocket", "Connection: Upgrade",
                         "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version: 13",
                         "Sec-WebSocket-Protocol: " + early.decode()):
                self.assertIn(line, head)
            self.assertNotIn("X-Secret", head)

            stats = self.gw.tunnel_stats()
            self.assertEqual(stats["tunnel_active_conns"], 1)
            self.assertTrue(stats["tunnel_connected"])
        finally:
            client.close()

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and self.gw.tunnel_stats()["tunnel_active_conns"]:
            time.sleep(0.05)
        stats = self.gw.tunnel_stats()
        self.assertEqual(stats["tunnel_active_conns"], 0)
        self.assertEqual(stats["tunnel_total_conns"], 1)
        self.assertEqual(stats["tunnel_rx_bytes"], len(hello) + len(ping))
        self.assertGreater(stats["tunnel_tx_bytes"], len(hello) + len(ping) + 10)
        self.assertTrue(stats["tunnel_connected"])  # recent activity window

    def test_route_change_closes_live_ws_splices(self):
        early = base64.urlsafe_b64encode(vless_header(uuid.UUID(self.gw.tunnel_uuid()).bytes)).rstrip(b"=")
        hello = ws_frame(b"HELLO")
        client = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            client.sendall(
                b"GET /ws HTTP/1.1\r\nHost: vpn.example.com\r\nUpgrade: websocket\r\n"
                b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: " + early + b"\r\n\r\n" + hello
            )
            self.assertIn(b"ECHO:" + hello, recv_until(client, b"ECHO:" + hello))
            self.assertEqual(len(self.srv._ws_upstreams), 1)
            self.gw._route_changed()
            # The splice ends now, not after WS_IDLE_LIMIT.
            client.settimeout(3)
            while client.recv(4096):
                pass
        finally:
            client.close()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and self.srv._ws_upstreams:
            time.sleep(0.02)
        self.assertEqual(self.srv._ws_upstreams, set())

        # Phone on Quick Tunnel reaches the PWA outside the tunnel: no false warning.
        self.gw._state.update({"running": True, "ip": "47.153.119.84"})
        self.runner.tun_up = True
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
            with self._get("/api/status", {"CF-Connecting-IP": "103.206.79.2"}) as resp:
                data = json.loads(resp.read())
        self.assertTrue(data["running"])
        self.assertFalse(data["client_protected"])
        self.assertTrue(data["phone_tunnel_active"])
        self.assertTrue(data["tunnel_connected"])

    def test_plain_get_ws_returns_426(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(self.base + "/ws", timeout=5)
        self.assertEqual(ctx.exception.code, 426)

    def test_tunnel_and_ovpn_endpoints(self):
        key = (Path(self._tmp.name) / "tunnel" / "profile_key").read_text(encoding="utf-8").strip()

        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._get("/api/tunnel/config", auth=False)
        self.assertEqual(ctx.exception.code, 401)
        with self._get("/api/tunnel/config", {"Host": "vpn.example.com", "X-Forwarded-Proto": "https"}) as resp:
            cfg = json.loads(resp.read())
        self.assertEqual(cfg["origin"], "https://vpn.example.com")
        self.assertIn("security=tls", cfg["vless_uri"])
        self.assertFalse(cfg["is_lan"])
        with self._get("/api/tunnel/config", {"Host": "vpn.example.com", "CF-Visitor": '{"scheme":"https"}'}) as resp:
            self.assertEqual(json.loads(resp.read())["origin"], "https://vpn.example.com")
        with self._get("/api/tunnel/config?origin=" + urllib.parse.quote("http://10.0.0.5:8787")) as resp:
            self.assertEqual(json.loads(resp.read())["origin"], "http://10.0.0.5:8787")
        with self._get("/api/tunnel/config?origin=javascript:alert(1)", {"Host": "vpn.example.com"}) as resp:
            self.assertEqual(json.loads(resp.read())["origin"], "http://vpn.example.com")

        with self._get(f"/api/tunnel/singbox.json?key={key}", {"Host": "vpn.example.com", "X-Forwarded-Proto": "https"}, auth=False) as resp:
            self.assertTrue(resp.headers["Content-Type"].startswith("application/json"))
            sb = json.loads(resp.read())
        self.assertEqual(sb["outbounds"][0]["server"], "vpn.example.com")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._get("/api/tunnel/singbox.json?key=bad", auth=False)
        self.assertEqual(ctx.exception.code, 401)
        with self._get("/api/tunnel/singbox.json") as resp:  # bearer also works
            self.assertEqual(resp.status, 200)

        with self._get(f"/api/tunnel/sub?key={key}", auth=False) as resp:
            self.assertEqual(resp.headers["Profile-Title"], "base64:RnJlZVZQTg==")
            self.assertTrue(resp.headers["Content-Type"].startswith("text/plain"))
            decoded = base64.b64decode(resp.read()).decode("utf-8")
        self.assertTrue(decoded.startswith("vless://"))
        self.assertTrue(decoded.strip().endswith("#FreeVPN"))

        servers = [make_server("vpngate", "203.0.113.1"), make_server("riseup", "198.51.100.1")]
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=(servers, {})):
            with self._get("/api/ovpn/profile?country=US&download=1") as resp:
                self.assertEqual(resp.headers["Content-Type"], "application/x-openvpn-profile")
                self.assertEqual(resp.headers["Content-Disposition"], 'attachment; filename="freevpn-us.ovpn"')
                body = resp.read().decode("utf-8")
            with self._get("/api/ovpn/profile?country=US", {"Host": "vpn.example.com", "X-Forwarded-Proto": "https"}) as resp:
                meta = json.loads(resp.read())
        self.assertIn("remote 198.51.100.1 1194 udp", body)
        self.assertNotIn("auth-user-pass", body)
        self.assertFalse(meta["requires_login"])
        self.assertTrue(meta["download_url"].startswith("https://vpn.example.com/api/ovpn/profile?country=US&download=1"))
        # The QR carries the profile key, never the gateway token.
        self.assertIn(f"key={key}", meta["download_url"])
        self.assertNotIn("token=", meta["download_url"])
        self.assertNotIn("secret123", meta["download_url"])
        self.assertTrue(meta["qr_svg"].startswith("<svg "))

    def test_ovpn_profile_accepts_profile_key(self):
        key = (Path(self._tmp.name) / "tunnel" / "profile_key").read_text(encoding="utf-8").strip()
        servers = [make_server("riseup", "198.51.100.1")]
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=(servers, {})):
            with self._get(f"/api/ovpn/profile?country=US&download=1&key={key}", auth=False) as resp:
                self.assertEqual(resp.headers["Content-Type"], "application/x-openvpn-profile")
                self.assertIn("remote 198.51.100.1 1194 udp", resp.read().decode("utf-8"))
            for bad in ("", "&key=bad", "&key="):
                with self.subTest(key=bad):
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        self._get(f"/api/ovpn/profile?country=US&download=1{bad}", auth=False)
                    self.assertEqual(ctx.exception.code, 401)
            # The admin token never opens anything from a URL, not even a link
            # an older PWA made: the profile key is what phones get.
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self._get("/api/ovpn/profile?country=US&download=1&token=secret123", auth=False)
            self.assertEqual(ctx.exception.code, 401)
        # The key opens profile routes only, not the rest of the API.
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._get(f"/api/status?key={key}", auth=False)
        self.assertEqual(ctx.exception.code, 401)

    def test_connect_and_rotate_async_flag(self):
        snap = self.gw.status()
        hdrs = {"Authorization": "Bearer secret123", "Content-Type": "application/json"}
        with mock.patch.object(self.gw, "connect_async", return_value=snap) as ca, \
                mock.patch.object(self.gw, "rotate_async", return_value=snap) as ra, \
                mock.patch.object(self.gw, "connect", return_value=snap) as sync_connect:
            for path, body in (("/api/connect", {"country": "DE", "async": True}), ("/api/rotate", {"async": True}), ("/api/connect", {"country": "FR"})):
                req = urllib.request.Request(self.base + path, data=json.dumps(body).encode(), headers=hdrs, method="POST")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertTrue(json.loads(resp.read())["ok"])
        self.assertEqual(ca.call_args.kwargs["country"], "DE")
        ra.assert_called_once()
        self.assertEqual(sync_connect.call_args.kwargs["country"], "FR")


# -- Home Server exit (Cambodia / KH) ------------------------------------------

KH_GEO = geo.GeoInfo(
    ip="103.206.79.2", country="Cambodia", country_code="KH", region="Phnom Penh", city="Phnom Penh"
)
HOME_ENV_KEYS = ("FREEVPN_HOME_ENABLE", "FREEVPN_HOME_COUNTRY", "FREEVPN_HOME_CITY", "FREEVPN_HOME_REGION")
ACCT_LISTING = (
    "Chain FREEVPN_HOME_ACCT (1 references)\n"
    "    pkts      bytes target     prot opt in     out     source               destination\n"
    "      10     1000 RETURN     all  --  wg0    eth0    0.0.0.0/0            0.0.0.0/0\n"
    "      20    50000 RETURN     all  --  eth0   wg0     0.0.0.0/0            0.0.0.0/0\n"
    "       3      300 RETURN     0    --  tailscale0 eth0  0.0.0.0/0            0.0.0.0/0\n"
    "       4     4000 RETURN     0    --  eth0   tailscale0  0.0.0.0/0            0.0.0.0/0\n"
)


class HomeRunner(FakeRunner):
    """FakeRunner that also answers the FREEVPN_HOME_ACCT listing commands."""

    def __init__(self, pid_file: Path) -> None:
        super().__init__(pid_file)
        self.acct_listing = ""

    def __call__(self, argv, *, input_text=None, timeout=15.0):
        cmd = [str(x) for x in argv]
        if cmd == ["iptables", "-nvx", "-L", linux_gateway.HOME_ACCT_CHAIN]:
            self.commands.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, self.acct_listing, "")
        return super().__call__(argv, input_text=input_text, timeout=timeout)


def clean_home_env(test: unittest.TestCase, **env: str) -> None:
    """Drop FREEVPN_HOME_* from the environment for one test, then set ``env``."""
    patcher = mock.patch.dict(os.environ, {})
    patcher.start()
    test.addCleanup(patcher.stop)
    for key in HOME_ENV_KEYS:
        os.environ.pop(key, None)
    os.environ.update(env)


def make_home_gateway(tmp: str, geo_box=None, **kwargs):
    """Gateway whose egress lookup reads ``geo_box["info"]`` (KH by default)."""
    box = geo_box if geo_box is not None else {"info": KH_GEO}

    def lookup(**_kw):
        info = box["info"]
        if isinstance(info, BaseException):
            raise info
        return info

    runner = HomeRunner(Path(tmp) / "openvpn" / "openvpn.pid")
    kwargs.setdefault("home_detect", True)
    gw = linux_gateway.LinuxVpnGateway(data_dir=tmp, runner=runner, geo_lookup=lookup, **kwargs)
    return gw, runner, box


def make_kh_server(provider: str = "vpngate", ip: str = "192.0.2.77"):
    srv = make_server(provider, ip)
    srv.country_code = "KH"
    srv.country_name = "Cambodia"
    return srv


class TestCambodiaGeo(unittest.TestCase):
    def test_kh_aliases_name_and_region(self):
        for value in ("KH", "kh", "Cambodia", "cambodia", "KHM", "Kampuchea", "Phnom Penh", " phnom penh "):
            self.assertEqual(geo.normalize_country(value), "KH", value)
        self.assertEqual(geo.country_name("KH"), "Cambodia")
        self.assertEqual(geo.country_region("KH"), "Asia-Pacific")
        self.assertIn({"code": "KH", "name": "Cambodia"}, geo.list_supported_countries())
        self.assertTrue(KH_GEO.is_country("cambodia"))


class TestHomeServerExit(unittest.TestCase):
    def setUp(self) -> None:
        clean_home_env(self)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def _home_gateway(self, **kwargs):
        gw, runner, box = make_home_gateway(self.tmp, **kwargs)
        gw.bootstrap()
        return gw, runner, box

    def _connect_home(self, gw, **kwargs):
        # _pid_alive=False: no (fake) OpenVPN pid is ever signalled.
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=False), \
                mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=AssertionError("no OpenVPN")):
            return gw.connect(**kwargs)

    # -- detection ---------------------------------------------------------

    def test_bootstrap_detects_home_egress(self):
        gw, _runner, _box = self._home_gateway()
        info = gw._home_info()
        self.assertEqual(
            {k: info[k] for k in ("enabled", "available", "ip", "country", "country_name", "city", "region")},
            {
                "enabled": True,
                "available": True,
                "ip": "103.206.79.2",
                "country": "KH",
                "country_name": "Cambodia",
                "city": "Phnom Penh",
                "region": "Phnom Penh",
            },
        )
        st = gw.status()
        self.assertEqual(st["home_exit"]["country"], "KH")
        self.assertEqual(st["mode"], "idle")

    def test_env_overrides_detected_values(self):
        clean_home_env(
            self, FREEVPN_HOME_COUNTRY="cambodia", FREEVPN_HOME_CITY="Siem Reap", FREEVPN_HOME_REGION="Siem Reap"
        )
        gw, _runner, _box = self._home_gateway(geo_box={"info": US_GEO})
        info = gw._home_info()
        self.assertEqual((info["country"], info["city"], info["region"]), ("KH", "Siem Reap", "Siem Reap"))
        self.assertEqual(info["ip"], US_GEO.ip)  # the IP is still detected

    def test_env_country_works_offline(self):
        clean_home_env(self, FREEVPN_HOME_COUNTRY="KH", FREEVPN_HOME_CITY="Phnom Penh")
        gw, _runner, _box = self._home_gateway(geo_box={"info": geo.GeoLookupError("offline")})
        info = gw._home_info()
        self.assertTrue(info["available"])
        self.assertEqual((info["country"], info["city"], info["ip"]), ("KH", "Phnom Penh", ""))

    def test_detection_failure_keeps_persisted_values(self):
        self._home_gateway()  # detects and persists KH
        gw2, _runner, _box = make_home_gateway(self.tmp, geo_box={"info": geo.GeoLookupError("offline")})
        gw2.bootstrap()
        self.assertEqual(gw2._home_info()["country"], "KH")
        self.assertEqual(gw2._home_info()["ip"], "103.206.79.2")

    def test_disabled_by_env(self):
        for value in ("0", "false", "no", "off"):
            clean_home_env(self, FREEVPN_HOME_ENABLE=value, FREEVPN_HOME_COUNTRY="KH")
            gw, _runner, _box = make_home_gateway(self.tmp)
            gw.bootstrap()
            info = gw._home_info()
            self.assertFalse(info["enabled"], value)
            self.assertFalse(info["available"], value)
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([], {})):
            st = gw.connect(provider="home")
            self.assertFalse(st["running"])
            self.assertIn("FREEVPN_HOME_ENABLE=0", st["error"])
            # Auto mode for KH falls back to OpenVPN (none here).
            st = gw.connect(country="KH")
        self.assertFalse(st["running"])
        self.assertEqual(st["error"], "No servers available for KH.")
        with mock.patch.object(vpn_providers, "list_providers", return_value=[]), \
                mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([], {})):
            self.assertEqual(gw.list_providers()["providers"], [])

    def test_fake_runner_does_not_detect_by_default(self):
        gw, _runner = make_gateway(self.tmp, geo_lookup=lambda **kw: KH_GEO)
        gw.bootstrap()
        self.assertFalse(gw._home_info()["available"])

    def test_unknown_location_rejects_explicit_home(self):
        gw, _runner, _box = self._home_gateway(geo_box={"info": geo.GeoLookupError("offline")})
        st = gw.connect(provider="home")
        self.assertFalse(st["running"])
        self.assertFalse(st["connecting"])
        self.assertIn("FREEVPN_HOME_COUNTRY", st["error"])

    # -- connect -----------------------------------------------------------

    def _assert_home_firewall(self, runner):
        commands = runner.commands
        rules = runner.rules
        chain = linux_gateway.HOME_ACCT_CHAIN
        # The accounting chain is jumped to first in FORWARD, in the same commit.
        forward = [r for r in rules if r[:3] == ["iptables", "-A", "FORWARD"]]
        self.assertEqual(forward[0], ["iptables", "-A", "FORWARD", "-j", chain])
        for spec in (("wg0", "eth0"), ("eth0", "wg0"), ("tailscale0", "eth0"), ("eth0", "tailscale0")):
            self.assertIn(["iptables", "-A", chain, "-i", spec[0], "-o", spec[1], "-j", "RETURN"], rules)
        self.assertIn(["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"], rules)
        self.assertIn(["iptables", "-A", "FORWARD", "-i", "tailscale0", "-o", "eth0", "-j", "ACCEPT"], rules)
        self.assertIn(["iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "eth0", "-j", "MASQUERADE"], rules)
        out4 = chain_rules(runner, "FREEVPN_OUT", last=True)
        eth_accept = ["iptables", "-A", "FREEVPN_OUT", "-m", "mark", "--mark", "0x100/0x100", "-o", "eth0", "-j", "ACCEPT"]
        self.assertIn(eth_accept, out4)
        # eth0 is the exit; the terminal REJECT only catches what is left.
        self.assertLess(out4.index(eth_accept), len(out4) - 1)
        self.assertFalse([c for c in commands if c[0].endswith("openvpn")])

    def _assert_home_status(self, st, *, auto=False):
        self.assertTrue(st["running"])
        self.assertFalse(st["connecting"])
        self.assertFalse(st["disconnecting"])
        self.assertEqual(st["mode"], "home")
        self.assertEqual((st["provider"], st["provider_name"]), ("home", "Home Server"))
        self.assertEqual((st["country"], st["country_name"]), ("KH", "Cambodia"))
        self.assertEqual((st["ip"], st["city"], st["region"]), ("103.206.79.2", "Phnom Penh", "Phnom Penh"))
        self.assertEqual(st["server"], "103.206.79.2")
        self.assertEqual(st["tunnel_if"], "eth0")
        self.assertIsNone(st["pid"])
        self.assertIsNone(st["error"])
        self.assertEqual(st["egress"], linux_gateway.EGRESS_US)  # "verified" in the egress vocabulary
        self.assertEqual(st["auto_provider"], auto)
        self.assertEqual(st["requested_provider"], "" if auto else "home")

    def test_connect_provider_home_with_killswitch_armed(self):
        gw, runner, _box = self._home_gateway()
        self.assertTrue(gw._killswitch)
        runner.clear()
        st = self._connect_home(gw, country="US", provider="home")  # country is ignored
        self._assert_home_status(st)
        self._assert_home_firewall(runner)
        # Still running with no OpenVPN pid or tun0.
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
            again = gw.status(check_egress=True)
        self._assert_home_status(again)
        sessions = gw.history()["sessions"]
        self.assertEqual(len(sessions), 1)
        self.assertEqual((sessions[0]["country"], sessions[0]["provider"]), ("KH", "home"))
        self.assertIsNone(sessions[0]["ended_at"])

    def test_auto_mode_kh_uses_home_exit(self):
        gw, runner, _box = self._home_gateway()
        runner.clear()
        for country in ("KH", "Cambodia", "phnom penh"):
            st = self._connect_home(gw, country=country, provider="auto")
            self._assert_home_status(st, auto=True)
        self._assert_home_firewall(runner)

    def test_server_id_home_direct(self):
        gw, _runner, _box = self._home_gateway()
        st = self._connect_home(gw, country="KH", server_id=linux_gateway.HOME_SERVER_ID)
        self.assertEqual(st["mode"], "home")

    def test_connect_async_home(self):
        gw, _runner, _box = self._home_gateway()
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
            snap = gw.connect_async(country="US", provider="home")
            self.assertTrue(snap["connecting"])
            self.assertEqual(snap["country"], "KH")
            self.assertIn("Home Server", snap["status_detail"])
            gw._async_thread.join(5)
        self._assert_home_status(gw.status())

    def test_egress_mismatch_is_reported_not_fatal(self):
        clean_home_env(self, FREEVPN_HOME_COUNTRY="KH")
        gw, _runner, box = self._home_gateway()
        box["info"] = geo.GeoInfo(ip="103.206.79.2", country_code="TH", city="Bangkok")
        st = self._connect_home(gw, country="KH")
        self.assertTrue(st["running"])
        self.assertEqual(st["country"], "KH")
        self.assertEqual(st["egress"], linux_gateway.EGRESS_NOT_US)
        self.assertIn("TH", st["egress_detail"])
        self.assertEqual(st["city"], "Phnom Penh")  # the wrong lookup is not remembered

    def test_watchdog_scheduler_and_rotate_in_home_mode(self):
        gw, runner, _box = self._home_gateway()
        self._connect_home(gw, provider="home")
        runner.clear()
        with mock.patch.object(gw, "_watchdog_failover", side_effect=AssertionError("failover")), \
                mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=AssertionError("no OpenVPN")):
            self.assertEqual(gw._watchdog_tick(), "home")
            gw.update_schedule({"auto_rotate_minutes": 5})
            self.assertEqual(gw._scheduler_tick(now=time.time() + 3600), "home")
            res = gw.rotate()
            self.assertTrue(res["ok"])
            self.assertFalse(res["rotated"])
            self.assertIn("single direct exit", res["message"])
            self._assert_home_status(res)
            res = gw.rotate_async()
            self.assertIn("single direct exit", res["message"])
            self.assertFalse(res["connecting"])
            self.assertIsNone(gw._async_thread)
            self._assert_home_status(gw.rotate(country="KH", provider="home"))
        self.assertFalse([c for c in runner.commands if c[0].endswith("openvpn")])
        self.assertEqual(len(gw.history()["sessions"]), 1)

    def test_killswitch_toggle_keeps_home_passthrough(self):
        gw, runner, _box = self._home_gateway()
        self._connect_home(gw, provider="home", killswitch=False)
        runner.clear()
        st = gw.set_killswitch(True)
        self.assertTrue(st["running"])
        self.assertIn(["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"], runner.rules)

    # -- switching ---------------------------------------------------------

    def test_switch_vpn_to_home_to_vpn_and_disconnect(self):
        gw, runner, box = self._home_gateway()
        us_srv = make_server("riseup", "198.51.100.10")

        # VPN (US) first: the kill switch is armed (not user-disconnected).
        box["info"] = US_GEO
        with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=fake_fetch([us_srv])), \
                mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                mock.patch.object(gw, "_stop_openvpn_process"):
            st = gw.connect(country="US", timeout=5.0)
        self.assertTrue(st["running"])
        self.assertEqual((st["mode"], st["provider"], st["tunnel_if"]), ("vpn", "riseup", "tun0"))
        self.assertFalse(gw._user_disconnected)

        # VPN -> Home: OpenVPN is stopped and eth0 opens despite the kill switch.
        box["info"] = KH_GEO
        runner.clear()
        st = self._connect_home(gw, country="KH")
        self._assert_home_status(st, auto=True)
        self._assert_home_firewall(runner)
        self.assertFalse(gw.pid_file.exists())

        # Home -> VPN (US).
        box["info"] = US_GEO
        runner.clear()
        with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=fake_fetch([us_srv])), \
                mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                mock.patch.object(gw, "_stop_openvpn_process"):
            st = gw.connect(country="US", timeout=5.0)
            self.assertTrue(st["running"])
            self.assertEqual((st["mode"], st["provider"], st["country"]), ("vpn", "riseup", "US"))
            self.assertIsNone(st["error"])
            self.assertTrue([c for c in runner.commands if c[0].endswith("openvpn")])
            self.assertEqual(gw._watchdog_tick(), "healthy")

        # Back to Home, then Disconnect.
        box["info"] = KH_GEO
        self._assert_home_status(self._connect_home(gw, provider="home"))
        runner.clear()
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
            st = gw.disconnect()
        self.assertFalse(st["running"])
        self.assertEqual(st["mode"], "idle")
        self.assertEqual((st["ip"], st["region"], st["tunnel_if"]), ("", "", ""))
        # Intentional disconnect keeps the normal passthrough.
        self.assertIn(["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"], runner.rules)
        self.assertEqual(gw._watchdog_tick(), "idle")

        sessions = gw.history()["sessions"]
        self.assertEqual(
            [(s["country"], s["provider"], s["end_reason"]) for s in reversed(sessions)],
            [
                ("US", "riseup", "switch"),
                ("KH", "home", "switch"),
                ("US", "riseup", "switch"),
                ("KH", "home", "disconnect"),
            ],
        )

    def test_failed_vpn_dial_from_home_keeps_passthrough(self):
        gw, runner, box = self._home_gateway()
        self._connect_home(gw, provider="home")
        runner.clear()
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([], {})):
            st = gw.connect(country="JP")
        self.assertFalse(st["running"])
        self.assertEqual(st["mode"], "idle")
        self.assertIn(["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"], runner.rules)

    def test_phone_auto_connect_and_boot_auto_connect_use_home(self):
        gw, _runner, _box = self._home_gateway()
        gw._state["country"] = "KH"
        gw._requested_provider = None
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
            gw._phone_auto_connect()
            gw._async_thread.join(5)
        self._assert_home_status(gw.status(), auto=True)

        gw2, _runner2, _box2 = make_home_gateway(tempfile.mkdtemp(dir=self.tmp))
        gw2.update_schedule({"auto_connect": {"enabled": True, "country": "KH", "provider": "home"}})
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
            gw2.bootstrap()
            gw2._async_thread.join(5)
        self._assert_home_status(gw2.status())

    # -- byte accounting ---------------------------------------------------

    def test_egress_bytes_and_usage_in_home_mode(self):
        gw, runner, _box = self._home_gateway()
        with mock.patch.object(linux_gateway, "_read_sys_net_bytes", return_value=(999_999, 999_999)):
            self.assertEqual(gw._egress_bytes(), (999_999, 999_999))  # VPN mode reads tun0
            self._connect_home(gw, provider="home")
            # Home mode: acct chain + Quick Tunnel/relay bytes, never tun0/eth0.
            self.assertEqual(gw._egress_bytes(), (0, 0))
            runner.acct_listing = ACCT_LISTING
            gw.record_tunnel_activity(70, 700)  # phone sent 70 B, received 700 B
            self.assertEqual(gw._egress_bytes(), (50_000 + 4_000 + 700, 1_000 + 300 + 70))
            gw._sample_usage()
            st = gw.status()
        self.assertEqual((st["bytes_in"], st["bytes_out"]), (54_700, 1_370))
        session = gw.history()["sessions"][0]
        self.assertEqual((session["rx_bytes"], session["tx_bytes"]), (54_700, 1_370))
        self.assertEqual(gw.usage(days=1)["today"], {"rx": 54_700, "tx": 1_370})

    def test_acct_chain_rules_added_once(self):
        gw, runner, _box = self._home_gateway()
        chain = linux_gateway.HOME_ACCT_CHAIN
        runner.filter_listing["iptables"] += "".join(
            f"-A {chain} {' '.join(spec)}\n" for spec in gw._home_acct_specs()
        )
        runner.clear()
        self._connect_home(gw, provider="home")
        self.assertTrue(runner.restores)
        self.assertFalse([r for r in runner.rules if r[:3] == ["iptables", "-A", chain]])
        for _binary, text in runner.restores:
            # Declaring the chain in a --noflush restore would flush its counters.
            self.assertNotIn(f":{chain} ", text)
        # The FORWARD jump comes back first after every flush, in the same commit.
        commit = restore_commits(runner, "iptables")[-1]
        self.assertLess(commit.index(["iptables", "-F", "FORWARD"]), commit.index(["iptables", "-A", "FORWARD", "-j", chain]))
        self.assertEqual(
            [r for r in commit if r[:3] == ["iptables", "-A", "FORWARD"]][0],
            ["iptables", "-A", "FORWARD", "-j", chain],
        )
        # No command touches the chain outside the commit.
        self.assertFalse([c for c in runner.commands if chain in c and c[1] != "-nvx"])

    def test_missing_acct_chain_is_created_in_the_commit(self):
        gw, runner, _box = self._home_gateway()
        chain = linux_gateway.HOME_ACCT_CHAIN
        runner.filter_listing["iptables"] = ""
        runner.clear()
        self._connect_home(gw, provider="home")
        text = [t for b, t in runner.restores if b == "iptables-restore"][-1]
        self.assertIn(f":{chain} - [0:0]\n", text)
        for spec in gw._home_acct_specs():
            self.assertIn(f"-A {chain} {' '.join(spec)}\n", text)

    # -- listings ----------------------------------------------------------

    def test_list_providers_includes_home(self):
        gw, _runner, _box = self._home_gateway()
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([make_server("riseup", "1.1.1.1")], {})):
            providers = gw.list_providers()["providers"]
        self.assertEqual(
            {k: providers[0][k] for k in ("id", "name", "description", "requires_auth", "available",
                                          "server_count", "country_count", "error")},
            {
                "id": "home",
                "name": "Home Server",
                "description": "Direct exit through this gateway (Cambodia)",
                "requires_auth": False,
                "available": True,
                "server_count": 1,
                "country_count": 1,
                "error": None,
            },
        )
        self.assertIn("riseup", [p["id"] for p in providers])

    def test_list_countries_adds_or_merges_home_row(self):
        gw, _runner, _box = self._home_gateway()
        us_row = {"code": "US", "name": "United States", "region": "Americas", "servers": 9,
                  "providers": ["riseup"], "best_ping_ms": 80, "best_speed_mbps": None,
                  "provider_details": [{"id": "riseup", "name": "RiseupVPN", "servers": 9}],
                  "best_provider": "riseup", "latency_measured": False}
        with mock.patch.object(vpn_providers, "list_all_countries", return_value=([us_row], {})):
            rows = gw.list_countries()["countries"]
        self.assertEqual([r["code"] for r in rows], ["KH", "US"])
        kh = rows[0]
        self.assertEqual(
            {k: kh[k] for k in ("name", "region", "servers", "providers", "best_provider",
                                "best_ping_ms", "latency_measured", "is_home")},
            {"name": "Cambodia", "region": "Asia-Pacific", "servers": 1, "providers": ["home"],
             "best_provider": "home", "best_ping_ms": 0, "latency_measured": True, "is_home": True},
        )
        self.assertEqual(kh["provider_details"][0]["id"], "home")

        kh_row = {"code": "KH", "name": "Cambodia", "region": "Asia-Pacific", "servers": 2,
                  "providers": ["vpngate"], "best_ping_ms": 40, "best_speed_mbps": 12.0,
                  "provider_details": [{"id": "vpngate", "name": "VPNGate", "servers": 2}],
                  "best_provider": "vpngate", "latency_measured": False}
        with mock.patch.object(vpn_providers, "list_all_countries", return_value=([us_row, kh_row], {})):
            rows = gw.list_countries()["countries"]
        self.assertEqual([r["code"] for r in rows], ["KH", "US"])
        self.assertEqual(rows[0]["servers"], 3)
        self.assertEqual(rows[0]["providers"], ["home", "vpngate"])
        self.assertEqual([d["id"] for d in rows[0]["provider_details"]], ["home", "vpngate"])
        self.assertEqual(rows[0]["best_speed_mbps"], 12.0)

        # provider=home lists only the home country; another provider hides it.
        with mock.patch.object(vpn_providers, "list_all_countries", side_effect=AssertionError("no fetch")):
            self.assertEqual([r["code"] for r in gw.list_countries(provider="home")["countries"]], ["KH"])
        with mock.patch.object(vpn_providers, "list_all_countries", return_value=([us_row], {})):
            self.assertEqual([r["code"] for r in gw.list_countries(provider="riseup")["countries"]], ["US"])

    def test_list_servers_has_synthetic_home_entry_without_probing(self):
        prober = mock.Mock(side_effect=AssertionError("home is never probed"))
        gw, _runner, _box = self._home_gateway(prober=prober)
        with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=AssertionError("no fetch")):
            res = gw.list_servers(country="KH", provider="home", probe=True)
        self.assertEqual(len(res["servers"]), 1)
        home = res["servers"][0]
        self.assertEqual(
            {k: home[k] for k in ("id", "provider", "provider_name", "ip", "country_code", "city", "ping_ms")},
            {"id": "home:direct", "provider": "home", "provider_name": "Home Server", "ip": "103.206.79.2",
             "country_code": "KH", "city": "Phnom Penh", "ping_ms": 0},
        )
        self.assertEqual(res["providers"][0]["id"], "home")

        kh_srv = make_kh_server()
        with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=fake_fetch([kh_srv])):
            probed = gw.probe_country("KH")
        self.assertEqual([s["id"] for s in probed["servers"]], ["home:direct", kh_srv.id])
        self.assertEqual((probed["best_provider"], probed["best_ping_ms"]), ("home", 0))
        self.assertEqual(prober.call_args_list[0].args[0], kh_srv.ip)

        with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=fake_fetch([])):
            self.assertEqual(gw.list_servers(country="JP")["servers"], [])
            self.assertEqual(gw.list_servers(country="JP", provider="home")["servers"], [])

    def test_render_direct_ovpn_points_to_other_methods(self):
        gw, _runner, _box = self._home_gateway()
        with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=fake_fetch([])):
            for kwargs in ({"country": "KH", "provider": "home"}, {"country": "KH"},
                           {"country": "KH", "server_id": "home:direct"}):
                res = gw.render_direct_ovpn(**kwargs)
                self.assertFalse(res["ok"])
                self.assertIn("Apple Network Relay, Quick Tunnel, or WireGuard", res["error"])
            self.assertEqual(gw.render_direct_ovpn(country="JP")["error"], "No servers available for JP.")
        # A real KH relay still gets its .ovpn in Auto mode.
        with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=fake_fetch([make_kh_server("riseup")])):
            self.assertTrue(gw.render_direct_ovpn(country="KH")["ok"])

    def test_pinned_provider_in_home_country_uses_openvpn(self):
        gw, _runner, _box = self._home_gateway()
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([], {})) as fetch:
            st = gw.connect(country="KH", provider="vpngate")
        fetch.assert_called_once_with(country="KH", provider="vpngate")
        self.assertFalse(st["running"])
        self.assertNotEqual(gw._state.get("mode"), "home")

    def test_favorite_label_and_prepare_phone(self):
        gw, _runner, _box = self._home_gateway()
        self.assertEqual(gw._favorite_label("KH", "home"), "Cambodia - Home Server")
        self._connect_home(gw, provider="home")
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
            res = gw.prepare_phone("https://vpn.example.com", connect=True)
        self.assertEqual(res["vpn"], "running")

    def test_home_exit_surfaces_city_location_in_status_listings_and_history(self):
        gw, _runner, _box = self._home_gateway()
        with mock.patch.object(vpn_providers, "list_all_countries", return_value=([], {})):
            countries = gw.list_countries(provider="home")["countries"]
        self.assertEqual(countries[0]["code"], "KH")
        self.assertEqual(countries[0]["cities"], ["Phnom Penh"])
        self.assertEqual(countries[0]["provider_details"][0]["cities"], ["Phnom Penh"])

        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([], {})):
            servers = gw.list_servers(country="KH", provider="home")
        self.assertEqual(servers["cities"], ["Phnom Penh"])
        self.assertEqual(servers["servers"][0]["location"], "Phnom Penh")

        st = self._connect_home(gw, provider="home")
        self.assertEqual(st["city"], "Phnom Penh")
        self.assertEqual(st["location"], "Phnom Penh")
        self.assertEqual(st["location_source"], "egress")

        hist = gw.history(limit=5)["sessions"]
        self.assertEqual(hist[0]["provider"], "home")
        self.assertEqual(hist[0]["city"], "Phnom Penh")


class TestDisconnectIsFast(unittest.TestCase):
    """Disconnect cancels a connect in flight instead of queueing behind it."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.srv = make_server("riseup", "198.51.100.10")

    def tearDown(self):
        self._tmp.cleanup()

    def _wait_idle(self, gw, timeout=3.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            st = gw.status()
            if not st["disconnecting"] and not st["connecting"]:
                return st
            time.sleep(0.01)
        self.fail(f"gateway still busy: {gw.status()}")

    def test_disconnect_does_not_wait_for_a_slow_server_fetch(self):
        gw, runner = make_gateway(self._tmp.name)
        gw.bootstrap()
        entered, release = threading.Event(), threading.Event()

        def slow_fetch(**_kw):
            entered.set()
            release.wait(10)
            return [self.srv], {}

        with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=slow_fetch), \
                mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                mock.patch.object(linux_gateway, "DISCONNECT_LOCK_WAIT", 0.2), \
                mock.patch.object(gw, "_stop_openvpn_process", return_value=False):
            gw.connect_async(country="US")
            self.assertTrue(entered.wait(2))
            t0 = time.monotonic()
            st = gw.disconnect()
            self.assertLess(time.monotonic() - t0, 1.0)
            self.assertFalse(st["running"])
            self.assertFalse(st["disconnecting"])
            # The fetch finishes later: the cancelled connect must not dial or
            # turn the VPN back on.
            release.set()
            gw._async_thread.join(5)
            st = gw.status()
        self.assertFalse(st["running"])
        self.assertFalse(st["connecting"])
        self.assertTrue(gw._user_disconnected)
        self.assertFalse([c for c in runner.commands if c[0].endswith("openvpn")])

    def test_disconnect_async_cancels_a_dial_attempt_at_once(self):
        # Egress never verifies, so the attempt would wait out its full timeout.
        gw, runner = make_gateway(self._tmp.name, geo_lookup=lambda **kw: None)
        gw.bootstrap()
        stop = mock.Mock(return_value=True)
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([self.srv], {})), \
                mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                mock.patch.object(gw, "_stop_openvpn_process", stop):
            gw.connect_async(country="US")
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not [c for c in runner.commands if c[0].endswith("openvpn")]:
                time.sleep(0.01)
            stop.reset_mock()
            t0 = time.monotonic()
            snap = gw.disconnect_async(delay=0)
            self.assertTrue(snap["disconnecting"])
            st = self._wait_idle(gw)
            self.assertLess(time.monotonic() - t0, 1.5)
            gw._async_thread.join(2)
            self.assertFalse(gw._async_thread.is_alive())
        self.assertFalse(st["running"])
        self.assertTrue(gw._user_disconnected)
        self.assertIsNone(st["error"])
        # The cancelled attempt killed the OpenVPN it had started.
        self.assertTrue(stop.called)
        self.assertEqual(len([c for c in runner.commands if c[0].endswith("openvpn")]), 1)

    def test_disconnect_after_disconnect_async_skips_the_same_firewall(self):
        gw, runner = make_gateway(self._tmp.name)
        gw.bootstrap()
        gw._state.update({"running": True, "mode": "vpn"})
        gw._user_disconnected = False
        runner.clear()
        with mock.patch.object(gw, "_stop_openvpn_process", return_value=True):
            gw.disconnect_async(delay=0)
            self._wait_idle(gw)
        flushes = [c for c in runner.rules if c == ["iptables", "-F", "FORWARD"]]
        self.assertEqual(len(flushes), 1, runner.rules)
        self.assertIn(["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"], runner.rules)

    def test_disconnect_reapplies_after_a_failed_refresh(self):
        gw, runner = make_gateway(self._tmp.name)
        gw.bootstrap()
        gw._firewall_error = "firewall refresh failed: boom"
        runner.clear()
        gw.disconnect()
        self.assertIn(["iptables", "-F", "FORWARD"], runner.rules)

    def test_stop_openvpn_escalates_to_sigkill_quickly(self):
        gw, _runner = make_gateway(self._tmp.name)
        gw.pid_file.parent.mkdir(parents=True, exist_ok=True)
        gw.pid_file.write_text("4242\n", encoding="utf-8")
        signals = []
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                mock.patch.object(linux_gateway, "OPENVPN_STOP_GRACE", 0.1), \
                mock.patch.object(os, "kill", side_effect=lambda pid, sig: signals.append(sig)):
            t0 = time.monotonic()
            self.assertTrue(gw._stop_openvpn_process())
            self.assertLess(time.monotonic() - t0, 1.5)
        self.assertEqual(signals, [linux_gateway.signal.SIGTERM, linux_gateway.signal.SIGKILL])
        self.assertFalse(gw.pid_file.exists())

    def test_status_polls_skip_tailscale_while_it_is_off(self):
        gw, runner = make_gateway(self._tmp.name, enable_tailscale=False)
        gw.bootstrap()
        runner.commands.clear()
        st = gw.status()
        self.assertFalse([c for c in runner.commands if c[0] == "tailscale"])
        self.assertFalse(st["ts_running"])
        on, on_runner = make_gateway(self._tmp.name, enable_tailscale=True)
        on_runner.commands.clear()
        self.assertEqual(on.status()["ts_state"], "NeedsLogin")
        self.assertTrue([c for c in on_runner.commands if c[0] == "tailscale"])


class TestRouteChangeResetsPhoneTunnels(unittest.TestCase):
    def test_reset_relay_tunnels_sends_sighup(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            self.assertFalse(gw.reset_relay_tunnels())  # no relay process
            proc = mock.Mock()
            proc.poll.return_value = None
            gw._relay_proc = proc
            self.assertTrue(gw.reset_relay_tunnels())
            proc.send_signal.assert_called_once_with(linux_gateway.signal.SIGHUP)
            proc.poll.return_value = 0  # exited: nothing to signal
            self.assertFalse(gw.reset_relay_tunnels())

    def test_disconnect_from_vpn_resets_tunnels_and_survives_a_bad_hook(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw.bootstrap()
            calls = []
            gw.add_route_change_hook(lambda: (_ for _ in ()).throw(RuntimeError("boom")))
            gw.add_route_change_hook(lambda: calls.append("reset"))
            gw._state.update({"running": True, "mode": "vpn"})
            with mock.patch.object(gw, "_stop_openvpn_process", return_value=False), \
                    mock.patch.object(gw, "reset_relay_tunnels") as sighup:
                st = gw.disconnect()
            self.assertFalse(st["running"])
            self.assertEqual(calls, ["reset"])
            sighup.assert_called_once()
            # Idle -> disconnect changes no route: open tunnels are left alone.
            calls.clear()
            with mock.patch.object(gw, "_stop_openvpn_process", return_value=False):
                gw.disconnect()
            self.assertEqual(calls, [])

    def test_connect_resets_tunnels_once_tun0_is_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw.bootstrap()
            calls = []
            gw.add_route_change_hook(lambda: calls.append("reset"))
            with mock.patch.object(vpn_providers, "fetch_all_servers",
                                   return_value=([make_server("riseup", "198.51.100.10")], {})), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                    mock.patch.object(gw, "_stop_openvpn_process", return_value=False):
                st = gw.connect(country="US", timeout=5.0)
            self.assertTrue(st["running"])
            self.assertEqual(calls, ["reset"])



class TestConnectPathLatency(unittest.TestCase):
    """Nothing on connect()'s critical path waits on a slow lookup or probe."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def _lazy_server(self, ip, resolver):
        srv = make_server("vpngate-mirror", ip, config="")
        srv._config_resolver = resolver
        return srv

    def test_profile_remotes_resolve_in_parallel(self):
        # Each resolver waits for all four: one at a time, the barrier breaks.
        barrier = threading.Barrier(4, timeout=3.0)

        def resolver(_timeout):
            barrier.wait()
            return SAMPLE_OVPN

        servers = [self._lazy_server(f"203.0.113.{i}", resolver) for i in range(1, 6)]
        fetched = []
        servers[4]._config_resolver = lambda _t: fetched.append(True) or SAMPLE_OVPN
        primary, _blocks, _cfg, remotes = linux_gateway.LinuxVpnGateway._collect_profile_parts(servers)
        self.assertIs(primary, servers[0])
        self.assertEqual([r[0] for r in remotes], [f"203.0.113.{i}" for i in range(1, 5)])
        # The fifth relay was never needed, so it was never fetched.
        self.assertEqual(fetched, [])

    def test_a_failed_parallel_resolve_falls_through_to_the_next_relay(self):
        def broken(_timeout):
            raise OSError("mirror down")

        servers = [
            self._lazy_server("203.0.113.1", broken),
            self._lazy_server("203.0.113.2", lambda _t: SAMPLE_OVPN),
            self._lazy_server("203.0.113.3", lambda _t: ""),
        ]
        primary, _blocks, _cfg, remotes = linux_gateway.LinuxVpnGateway._collect_profile_parts(servers)
        self.assertIs(primary, servers[1])
        self.assertEqual(remotes, [("203.0.113.2", 1194, "udp")])

    def test_openvpn_fails_over_from_a_dead_remote_in_five_seconds(self):
        gw, _ = make_gateway(self._tmp.name)
        gw._build_profile([make_server("riseup", "198.51.100.10")])
        lines = gw.profile_file.read_text("utf-8").splitlines()
        self.assertIn("connect-timeout 5", lines)
        self.assertNotIn("connect-timeout 10", lines)

    def test_connect_probe_is_capped_and_cancellable(self):
        gw, _ = make_gateway(self._tmp.name, prober=LatencyTable({"198.51.100.10": 20}))
        gw.bootstrap()
        gw._stop_openvpn_process = lambda: None
        seen = {}

        def probe_servers(servers, **kwargs):
            seen.update(kwargs)
            return {}

        with mock.patch.object(latency, "probe_servers", side_effect=probe_servers), \
                mock.patch.object(vpn_providers, "fetch_all_servers",
                                  return_value=([make_server("riseup", "198.51.100.10")], {})), \
                mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
            self.assertTrue(gw.connect(country="US", timeout=5.0)["running"])
        self.assertEqual(seen["max_wait"], linux_gateway.CONNECT_PROBE_MAX_WAIT)
        self.assertIs(seen["cancel_event"], gw._cancel_wake)
        # Listings keep the uncapped probe.
        seen.clear()
        with mock.patch.object(latency, "probe_servers", side_effect=probe_servers):
            gw._probe([make_server("riseup", "198.51.100.10")])
        self.assertIsNone(seen["max_wait"])
        self.assertIsNone(seen["cancel_event"])

    def test_connect_reads_relay_cities_from_the_cache_only(self):
        gw, _ = make_gateway(self._tmp.name)
        gw.bootstrap()
        with mock.patch.object(vpn_providers, "enrich_locations", return_value=0) as enrich, \
                mock.patch.object(vpn_providers, "warm_locations") as warm, \
                mock.patch.object(vpn_providers, "fetch_all_servers",
                                  return_value=([make_server("riseup", "198.51.100.10")], {})), \
                mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
            self.assertTrue(gw.connect(country="US", timeout=5.0)["running"])
        self.assertTrue(enrich.called)
        self.assertTrue(all(call.kwargs["network"] is False for call in enrich.call_args_list))
        warm.assert_not_called()  # offline runner: no background lookups

    def test_live_connect_warms_uncached_cities_in_the_background(self):
        gw, runner = make_gateway(self._tmp.name)
        srv = make_server("riseup", "198.51.100.10")
        with mock.patch.object(linux_gateway, "_default_runner", runner), \
                mock.patch.object(vpn_providers, "warm_locations") as warm:
            gw._warm_locations([srv, "not a server"])
        warm.assert_called_once_with([srv])

    def test_default_egress_probe_races_https_sources(self):
        gw = linux_gateway.LinuxVpnGateway(data_dir=self._tmp.name, runner=FakeRunner(Path(self._tmp.name) / "p"))
        self.assertIs(gw._egress_probe, geo.fast_egress_probe)
        injected, _ = make_gateway(self._tmp.name)
        self.assertIsNone(injected._egress_probe)

    def test_connect_loop_never_falls_back_to_the_slow_geo_lookup(self):
        calls = []

        def slow_lookup(**kw):
            calls.append(kw)
            return US_GEO

        def failing_probe():
            raise geo.GeoLookupError("no source answered")

        gw, _ = make_gateway(self._tmp.name, geo_lookup=slow_lookup, egress_probe=failing_probe)
        self.assertIsNone(gw._probe_egress(fallback=False))
        self.assertEqual(calls, [])
        # Status and the watchdog still fall back.
        self.assertEqual(gw._probe_egress(), US_GEO)
        self.assertEqual(len(calls), 1)

    def test_tun0_counts_as_up_once_the_redirect_routes_are_in(self):
        gw, runner = make_gateway(self._tmp.name)
        runner.tun_up = True
        self.assertTrue(gw._tun_routed())  # fake runners only model the link
        routes = {"out": "10.8.0.0/24 proto kernel scope link src 10.8.0.6\n"}
        live = mock.Mock(side_effect=lambda argv, **kw: subprocess.CompletedProcess(
            argv, 0, routes["out"] if argv[:2] == ["ip", "-4"] else "", ""
        ))
        gw._runner = live
        with mock.patch.object(linux_gateway, "_default_runner", live):
            # Address only: the probe would still leave via eth0.
            self.assertFalse(gw._tun_routed())
            routes["out"] += "0.0.0.0/1 via 10.8.0.5\n128.0.0.0/1 via 10.8.0.5\n"
            self.assertTrue(gw._tun_routed())
        self.assertIn(["ip", "-4", "route", "show", "dev", "tun0"], [c.args[0] for c in live.call_args_list])

    def test_tcp_reachability_overlaps_the_latency_probe(self):
        gw, runner = make_gateway(self._tmp.name)
        alive = make_server("vpngate", "203.0.113.1", proto="tcp")
        dead = make_server("vpngate", "203.0.113.2", proto="tcp")
        measured = make_server("vpngate", "203.0.113.3", proto="tcp")
        ordered = [dead, measured, alive]
        verdict = {"203.0.113.1": True, "203.0.113.2": False, "203.0.113.3": False}
        with mock.patch.object(linux_gateway, "_default_runner", runner), \
                mock.patch.object(linux_gateway, "_tcp_reachable", side_effect=lambda host, port: verdict[host]):
            pending = gw._start_tcp_reachability(ordered, known={})
            self.assertEqual([s for s, _f in pending], ordered)
            # The latency probe that ran meanwhile reached ``measured``.
            known = {latency.server_probe_key(measured): latency.ProbeResult(
                measured.ip, measured.port, "tcp", True, 30, time.time())}
            result = gw._prioritize_reachable_tcp(ordered, known=known, pending=pending)
        self.assertEqual(result, [measured, alive, dead])
