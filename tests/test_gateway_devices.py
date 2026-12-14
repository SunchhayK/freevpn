"""Offline tests for LinuxVpnGateway multi-device WireGuard, session history and scheduler."""

from __future__ import annotations

import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from us_proxy import linux_gateway, vpn_providers

from test_linux_gateway import US_GEO, FakeRunner, make_server


class DumpRunner(FakeRunner):
    """FakeRunner whose ``wg show wg0 dump`` output is set per test."""

    def __init__(self, pid_file: Path) -> None:
        super().__init__(pid_file)
        self.peers: list[tuple[str, int, int, int]] = []
        self.fail_wg_set = False

    def __call__(self, argv, *, input_text=None, timeout=15.0):
        cmd = [str(x) for x in argv]
        if cmd[:3] == ["wg", "show", "wg0"]:
            self.commands.append(cmd)
            lines = ["priv\tpub\t51820\toff"] + [
                f"{pub}\t(none)\t1.1.1.1:1234\t10.66.66.9/32\t{hs}\t{rx}\t{tx}\t25"
                for pub, hs, rx, tx in self.peers
            ]
            return subprocess.CompletedProcess(cmd, 0, "\n".join(lines) + "\n", "")
        if cmd[:2] == ["wg", "set"] and self.fail_wg_set:
            self.commands.append(cmd)
            return subprocess.CompletedProcess(cmd, 1, "", "no such device")
        return super().__call__(argv, input_text=input_text, timeout=timeout)


def make_gateway(tmp: str, **kwargs):
    runner = DumpRunner(Path(tmp) / "openvpn" / "openvpn.pid")
    kwargs.setdefault("geo_lookup", lambda **kw: US_GEO)
    gw = linux_gateway.LinuxVpnGateway(data_dir=tmp, runner=runner, wg_lan_host="192.168.1.5", **kwargs)
    return gw, runner


def connect(gw, ip="198.51.100.10", provider="riseup"):
    with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([make_server(provider, ip)], {})):
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
            res = gw.connect(country="US", timeout=5.0)
    assert res["running"], res
    return res


class TestDevices(unittest.TestCase):
    def test_default_device_wraps_existing_peer(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            pub = gw._ensure_wg_keys()["client_pub"]
            runner.peers = [(pub, int(time.time()) - 10, 111, 222)]
            devices = gw.list_devices()
            self.assertTrue(devices["ok"])
            self.assertEqual(len(devices["devices"]), 1)
            dev = devices["devices"][0]
            self.assertEqual(
                sorted(dev),
                sorted(["id", "name", "address", "public_key", "created_at", "last_handshake",
                        "rx_bytes", "tx_bytes", "online"]),
            )
            self.assertEqual((dev["id"], dev["name"], dev["address"]), ("default", "iPhone", "10.66.66.2"))
            self.assertEqual((dev["public_key"], dev["rx_bytes"], dev["tx_bytes"]), (pub, 111, 222))
            self.assertTrue(dev["online"])

            cfg = gw.render_device_config("default", endpoint_host="203.0.113.9")
            legacy = gw.render_client_config(endpoint_host="203.0.113.9")
            self.assertEqual(cfg["config"], legacy["config"])
            self.assertEqual(cfg["filename"], "freevpn-iphone.conf")

            with self.assertRaises(ValueError):
                gw.remove_device("default")
            renamed = gw.rename_device("default", "  Mom's\tiPhone  ")
            self.assertEqual(renamed["device"]["name"], "Mom's iPhone")
            self.assertEqual(gw.list_devices()["devices"][0]["name"], "Mom's iPhone")

    def test_add_rename_remove_applies_live_and_persists(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            runner.commands.clear()
            added = gw.add_device("Pixel")
            self.assertTrue(added["ok"])
            dev = added["device"]
            self.assertEqual(dev["address"], "10.66.66.3")
            self.assertNotIn("private_key", dev)
            self.assertIn("Address=10.66.66.3/32\n", added["config"])
            self.assertIn("Endpoint=192.168.1.5:51820\n", added["config"])
            self.assertTrue(added["qr_svg"].startswith("<svg "))
            self.assertIn(
                ["wg", "set", "wg0", "peer", dev["public_key"], "allowed-ips", "10.66.66.3/32"],
                runner.commands,
            )
            second = gw.add_device("Laptop")["device"]
            self.assertEqual(second["address"], "10.66.66.4")

            # Removing frees the address for the next device.
            self.assertEqual(gw.remove_device(dev["id"]), {"ok": True})
            self.assertIn(["wg", "set", "wg0", "peer", dev["public_key"], "remove"], runner.commands)
            self.assertEqual(gw.add_device("Tablet")["device"]["address"], "10.66.66.3")
            with self.assertRaises(KeyError):
                gw.remove_device(dev["id"])
            with self.assertRaises(ValueError):
                gw.add_device("   ")

            # Persisted and rendered into wg0.conf on the next bootstrap.
            gw2, _ = make_gateway(tmp)
            names = [d["name"] for d in gw2.list_devices()["devices"]]
            self.assertEqual(names, ["iPhone", "Laptop", "Tablet"])
            gw2.bootstrap()
            conf = (Path(tmp) / "wg" / "wg0.conf").read_text()
            self.assertEqual(conf.count("[Peer]"), 3)
            self.assertIn(f"PublicKey = {second['public_key']}\nAllowedIPs = 10.66.66.4/32", conf)
            cfg = gw2.render_device_config(second["id"])
            self.assertIn("Address=10.66.66.4/32", cfg["config"])
            self.assertEqual(cfg["filename"], "freevpn-laptop.conf")

    def test_wg_set_failure_does_not_persist(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            runner.fail_wg_set = True
            with self.assertRaises(linux_gateway.LinuxGatewayError):
                gw.add_device("Broken")
            self.assertEqual(len(gw.list_devices()["devices"]), 1)

    def test_address_pool_exhaustion(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            with mock.patch.object(linux_gateway, "WG_DEVICE_LAST_HOST", 4):
                gw.add_device("a")
                gw.add_device("b")
                with self.assertRaises(ValueError):
                    gw.add_device("c")

    def test_wireguard_stats_aggregates_all_peers(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            now = int(time.time())
            runner.peers = [("A", 0, 10, 20), ("B", now - 5, 1, 2), ("C", now - 999, 100, 200)]
            stats = gw.wireguard_stats()
            self.assertTrue(stats["wg_peer_connected"])
            self.assertEqual(stats["wg_last_handshake"], now - 5)
            self.assertEqual((stats["wg_rx_bytes"], stats["wg_tx_bytes"]), (111, 222))
            self.assertEqual(stats["wg_devices_online"], 1)


class TestSessionHistory(unittest.TestCase):
    def test_connect_rotate_disconnect_and_crash_are_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            counters = {"v": (0, 0)}
            with mock.patch.object(linux_gateway, "_read_sys_net_bytes", side_effect=lambda _i: counters["v"]):
                connect(gw)
                counters["v"] = (5000, 700)
                hist = gw.history()
                live = hist["sessions"][0]
                self.assertIsNone(live["ended_at"])
                self.assertEqual((live["country"], live["provider"], live["server"]), ("US", "riseup", "198.51.100.10"))
                self.assertEqual((live["rx_bytes"], live["tx_bytes"]), (5000, 700))

                # Rotation closes the session with the tun0 bytes seen so far.
                counters["v"] = (6000, 800)
                with mock.patch.object(
                    vpn_providers, "fetch_all_servers",
                    return_value=([make_server("coopvpn", "198.51.100.20")], {}),
                ), mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                        mock.patch.object(gw, "_stop_openvpn_process"):
                    gw.rotate()
                counters["v"] = (50, 5)  # new tun0 starts near zero
                gw._sample_usage()
                counters["v"] = (150, 25)
                with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                    gw.disconnect()

                connect(gw)
                gw._state["running"] = True
                gw._user_disconnected = False
                runner.tun_up = False
                with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                    gw.status()

            hist = gw.history(limit=10)
            reasons = [s["end_reason"] for s in hist["sessions"]]
            self.assertEqual(reasons, ["dropped", "disconnect", "rotate"])
            rotated = hist["sessions"][2]
            self.assertEqual((rotated["rx_bytes"], rotated["tx_bytes"]), (6000, 800))
            second = hist["sessions"][1]
            self.assertEqual(second["provider"], "coopvpn")
            self.assertEqual((second["rx_bytes"], second["tx_bytes"]), (100, 20))
            self.assertEqual(hist["totals"]["sessions"], 3)
            self.assertEqual(hist["totals"]["rx_bytes"], 6100)
            self.assertEqual(hist["totals"]["usage"]["today_rx"], 6100)
            self.assertEqual(gw.usage()["today"], {"rx": 6100, "tx": 820})
            self.assertEqual(len(gw.usage()["by_day"]), 30)

            self.assertEqual(gw.clear_history(), {"ok": True})
            self.assertEqual(gw.history()["sessions"], [])
            self.assertEqual(gw.usage()["today"]["rx"], 6100)

    def test_watchdog_reconnect_ends_session_as_watchdog(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            connect(gw)
            runner.tun_up = False
            with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([], {})), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                self.assertEqual(gw._watchdog_tick(), "reconnect")
            self.assertEqual(gw.history()["sessions"][0]["end_reason"], "watchdog")


class TestScheduler(unittest.TestCase):
    def test_auto_rotate_respects_interval_quiet_hours_and_idle(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            self.assertEqual(gw._scheduler_tick(), "off")
            gw.update_schedule({"auto_rotate_minutes": 30})
            self.assertEqual(gw._scheduler_tick(), "idle")  # not connected
            connect(gw)
            start = gw._state["connected_at"]
            self.assertEqual(gw._scheduler_tick(now=start + 60), "waiting")
            gw.update_schedule({"quiet_hours": {"enabled": True, "start": "00:00", "end": "23:59"}})
            with mock.patch.object(linux_gateway.gateway_store, "in_quiet_hours", return_value=True):
                self.assertEqual(gw._scheduler_tick(now=start + 3600), "quiet")
            with mock.patch.object(gw, "rotate", return_value={}) as rot:
                with mock.patch.object(linux_gateway.gateway_store, "in_quiet_hours", return_value=False):
                    self.assertEqual(gw._scheduler_tick(now=start + 31 * 60), "rotate")
                gw._async_thread.join(5)
            rot.assert_called_once_with(_end_reason="auto_rotate")

    def test_auto_rotate_records_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw.bootstrap()
            connect(gw)
            with mock.patch.object(
                vpn_providers, "fetch_all_servers", return_value=([make_server("riseup", "198.51.100.30")], {})
            ), mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                    mock.patch.object(gw, "_stop_openvpn_process"):
                gw.rotate(_end_reason="auto_rotate")
            self.assertEqual(gw.history()["sessions"][1]["end_reason"], "auto_rotate")

    def test_auto_connect_at_bootstrap(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            with mock.patch.object(gw, "connect_async") as ca:
                gw.bootstrap()
            ca.assert_not_called()
            gw.update_schedule({"auto_connect": {"enabled": True, "country": "DE", "provider": "auto"}})
            gw2, _ = make_gateway(tmp)
            with mock.patch.object(gw2, "connect_async", return_value={}) as ca:
                gw2.bootstrap()
            ca.assert_called_once_with(country="DE", provider=None, _automatic=True)

    def test_scheduler_thread_is_opt_in_for_injected_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw.bootstrap()
            self.assertIsNone(gw._scheduler_thread)
            gw2, _ = make_gateway(tmp, enable_scheduler=True)
            gw2.bootstrap()
            try:
                self.assertTrue(gw2._scheduler_thread.is_alive())
            finally:
                gw2.stop_scheduler()


class TestFavoritesGateway(unittest.TestCase):
    def test_add_remove_with_default_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            out = gw.update_favorites({"action": "add", "country": "jp", "provider": "vpngate"})
            self.assertEqual(out["favorites"], [{"country": "JP", "provider": "vpngate", "label": "Japan - VPNGate"}])
            gw.update_favorites({"action": "add", "country": "US", "provider": None})
            self.assertEqual(gw.list_favorites()["favorites"][1]["label"], "United States")
            out = gw.update_favorites({"action": "remove", "country": "JP", "provider": "vpngate"})
            self.assertEqual([f["country"] for f in out["favorites"]], ["US"])
            with self.assertRaises(ValueError):
                gw.update_favorites({"action": "toggle", "country": "US"})


if __name__ == "__main__":
    unittest.main()
