"""Offline unit tests for LinuxVpnGateway, web_app, and qr.render_svg."""

from __future__ import annotations

import json
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from us_proxy import geo, linux_gateway, qr, vpn_providers, web_app

SAMPLE_CA = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----"
SAMPLE_CERT = "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----"
SAMPLE_KEY = "-----BEGIN RSA PRIVATE KEY-----\nKEY\n-----END RSA PRIVATE KEY-----"
SAMPLE_OVPN = (
    "client\ndev tun\nremote 1.2.3.4 1194 udp\n"
    f"<ca>\n{SAMPLE_CA}\n</ca>\n<cert>\n{SAMPLE_CERT}\n</cert>\n<key>\n{SAMPLE_KEY}\n</key>\n"
)


class FakeRunner:
    def __init__(self, pid_file: Path) -> None:
        self.pid_file = pid_file
        self.commands: list[list[str]] = []
        self.key_counter = 0
        self.tun_up = False

    def __call__(self, argv, *, input_text=None, timeout=15.0):
        cmd = [str(x) for x in argv]
        self.commands.append(cmd)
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
            self.assertIn(["iptables", "-P", "FORWARD", "DROP"], runner.commands)
            self.assertIn(["ip6tables", "-P", "FORWARD", "DROP"], runner.commands)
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
                runner.commands,
            )
            self.assertIn(
                ["iptables", "-A", "FORWARD", "-i", "tailscale0", "-o", "tun0", "-j", "ACCEPT"],
                runner.commands,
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
            runner.commands.clear()
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                st_disc = gw.disconnect()
            self.assertFalse(st_disc["running"])
            self.assertTrue(st_disc["killswitch"])
            self.assertIn(
                ["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"],
                runner.commands,
            )

            # Unexpected crash (running=True, _user_disconnected=False, pid dead) keeps kill switch closed
            runner.commands.clear()
            gw._state["running"] = True
            gw._user_disconnected = False
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                st_crash = gw.status(check_egress=False)
            self.assertFalse(st_crash["running"])
            self.assertNotIn(
                ["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"],
                runner.commands,
            )

            # Disabling kill switch after a crash restores passthrough
            runner.commands.clear()
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                st_off = gw.set_killswitch(False)
            self.assertFalse(st_off["running"])
            self.assertFalse(st_off["killswitch"])
            self.assertIn(
                ["iptables", "-A", "FORWARD", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"],
                runner.commands,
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
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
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
