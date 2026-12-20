"""Races between the watchdog, user actions and phone tunnels on the Linux gateway."""

from __future__ import annotations

import tempfile
import unittest
from unittest import mock

from us_proxy import linux_gateway, vpn_providers

from tests.test_linux_gateway import US_GEO, make_gateway, make_server


class TestWatchdogYieldsToUser(unittest.TestCase):
    """The watchdog decides to fail over, then spends seconds probing the
    egress outside every lock. Whatever the user did meanwhile wins."""

    def _connected(self, tmp):
        gw, runner = make_gateway(tmp)
        gw.bootstrap()
        servers = [make_server("riseup", "198.51.100.10"), make_server("riseup", "198.51.100.11")]
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=(servers, {})), \
                mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
            self.assertTrue(gw.connect(country="US", timeout=5.0)["running"])
        runner.tun_up = True
        gw._wd_probe_failures = 1  # the next failed probe triggers a failover
        gw._wd_last_rx_change -= linux_gateway.WATCHDOG_PROBE_INTERVAL + 1
        return gw, runner

    def test_disconnect_during_probe_cancels_failover(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected(tmp)

            def probe_while_user_disconnects():
                with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                    gw.disconnect()
                return None  # the probe itself failed

            gw._egress_probe = probe_while_user_disconnects
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                    mock.patch.object(linux_gateway, "_read_sys_net_bytes", return_value=(0, 0)), \
                    mock.patch.object(gw, "connect", side_effect=AssertionError("watchdog redialed")):
                self.assertEqual(gw._watchdog_tick(), "idle")
            st = gw.status()
            self.assertFalse(st["running"])
            self.assertEqual(st["status_detail"], "")
            self.assertNotIn("198.51.100.10", gw._state["bad_servers"])
            self.assertEqual(gw._wd_retries, 0)

    def test_user_connect_during_probe_is_not_torn_down(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected(tmp)
            first = gw._state["connected_at"]

            def probe_while_user_reconnects():
                # The user picked another server and it came up meanwhile.
                with gw._lock:
                    gw._state["connected_at"] = first + 5
                    gw._state["server"] = "198.51.100.11"
                return None

            gw._egress_probe = probe_while_user_reconnects
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                    mock.patch.object(linux_gateway, "_read_sys_net_bytes", return_value=(0, 0)), \
                    mock.patch.object(gw, "connect", side_effect=AssertionError("watchdog redialed")):
                self.assertEqual(gw._watchdog_tick(), "idle")
            self.assertNotIn("198.51.100.11", gw._state["bad_servers"])
            self.assertEqual(gw._wd_retries, 0)

    def test_failover_still_runs_when_nothing_changed(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected(tmp)
            gw._egress_probe = lambda: None
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                    mock.patch.object(linux_gateway, "_read_sys_net_bytes", return_value=(0, 0)), \
                    mock.patch.object(gw, "connect", return_value={}) as conn:
                self.assertEqual(gw._watchdog_tick(), "reconnect")
                conn.assert_called_once()
            self.assertIn("198.51.100.10", gw._state["bad_servers"])

    def test_healthy_probe_unaffected(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected(tmp)
            gw._egress_probe = lambda: US_GEO
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                    mock.patch.object(linux_gateway, "_read_sys_net_bytes", return_value=(0, 0)):
                self.assertEqual(gw._watchdog_tick(), "healthy")


if __name__ == "__main__":
    unittest.main()
