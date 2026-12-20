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



class TestConnectNeverStrandsState(unittest.TestCase):
    """A connect that cannot proceed must not tear down the tunnel, and one
    that fails mid-flight must not leave ``connecting`` set forever."""

    def _connected(self, tmp):
        gw, runner = make_gateway(tmp)
        gw.bootstrap()
        with mock.patch.object(vpn_providers, "fetch_all_servers",
                               return_value=([make_server("riseup", "198.51.100.10")], {})), \
                mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
            self.assertTrue(gw.connect(country="US", timeout=5.0)["running"])
        return gw, runner

    def test_unknown_provider_is_refused_before_the_tunnel_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected(tmp)
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                for call in (
                    lambda: gw.connect(country="US", provider="removed-provider"),
                    lambda: gw.connect_async(country="US", provider="removed-provider"),
                    lambda: gw.rotate(provider="removed-provider"),
                    lambda: gw.rotate_async(provider="removed-provider"),
                ):
                    with self.assertRaisesRegex(ValueError, "Unknown VPN provider"):
                        call()
                st = gw.status()
            self.assertTrue(st["running"])
            self.assertFalse(st["connecting"])
            self.assertTrue(runner.pid_file.exists())  # OpenVPN was never stopped
            self.assertIsNone(gw._requested_provider)
            self.assertFalse(gw._user_disconnected)

    def test_listings_refuse_unknown_provider_with_value_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _runner = make_gateway(tmp)
            for call in (
                lambda: gw.list_countries(provider="nope"),
                lambda: gw.list_servers(country="US", provider="nope"),
                lambda: gw.probe_country("US", provider="nope"),
            ):
                with self.assertRaisesRegex(ValueError, "Unknown VPN provider"):
                    call()

    def test_unexpected_failure_mid_connect_settles_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected(tmp)
            with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=RuntimeError("boom /secret")), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                with self.assertRaises(RuntimeError):
                    gw.connect(country="US")
                st = gw.status()
            self.assertFalse(st["connecting"])
            self.assertFalse(st["running"])
            self.assertIn("unexpectedly", st["error"])
            self.assertNotIn("secret", st["error"])
            # The watchdog is no longer locked out by a phantom connect in flight.
            self.assertFalse(gw._watchdog_busy())

    def test_unexpected_failure_mid_async_connect_stays_opaque(self):
        # The PWA always posts async:true, so this is the path production uses.
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected(tmp)
            with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=RuntimeError("boom /secret")), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                gw.connect_async(country="US")
                gw._async_thread.join(5)
                st = gw.status()
            self.assertFalse(st["connecting"])
            self.assertFalse(st["running"])
            self.assertIn("unexpectedly", st["error"])
            self.assertNotIn("secret", st["error"])
            self.assertFalse(gw._watchdog_busy())

    def test_async_connect_failure_with_a_user_error_keeps_its_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected(tmp)
            err = linux_gateway.LinuxGatewayError("OpenVPN binary missing")
            with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=err), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                gw.connect_async(country="US")
                gw._async_thread.join(5)
            self.assertEqual(gw.status()["error"], "OpenVPN binary missing")
            self.assertFalse(gw._state["connecting"])

    def test_late_failure_of_an_automatic_connect_leaves_a_user_connect_alone(self):
        import threading

        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected(tmp)
            servers = [make_server("riseup", "198.51.100.11")]
            b_fetching, release_b = threading.Event(), threading.Event()
            results = {}

            def user_connect():
                results["b"] = gw.connect(country="US", timeout=5.0)

            def fetch(**_kw):
                if threading.current_thread().name == "user-connect":
                    b_fetching.set()  # B holds _op_lock and owns the state now
                    release_b.wait(10)
                    return servers, {}
                threading.Thread(target=user_connect, name="user-connect", daemon=True).start()
                raise RuntimeError("provider parser bug")  # A fails mid-flight

            real_settle = gw._settle_failed_connect

            def settle_late(gen, exc):
                self.assertTrue(b_fetching.wait(5))  # A's except lags behind B's claim
                real_settle(gen, exc)

            with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=fetch), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                    mock.patch.object(gw, "_settle_failed_connect", side_effect=settle_late):
                with self.assertRaises(RuntimeError):
                    gw.connect(country="US", _automatic=True)
                with gw._lock:
                    mid = dict(gw._state)
                    busy = gw._watchdog_busy()
                release_b.set()
                for t in threading.enumerate():
                    if t.name == "user-connect":
                        t.join(10)
            self.assertTrue(mid["connecting"])
            self.assertIsNone(mid["error"])
            self.assertTrue(busy)
            self.assertTrue(results["b"]["running"])
            self.assertIsNone(gw._state["error"])

    def test_failure_after_a_disconnect_leaves_the_disconnect_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected(tmp)

            def fetch_then_user_disconnects(**_kw):
                gw._cancel_connects()  # what disconnect() does first
                raise RuntimeError("boom")

            with mock.patch.object(vpn_providers, "fetch_all_servers", side_effect=fetch_then_user_disconnects), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                with self.assertRaises(RuntimeError):
                    gw.connect(country="US")
            self.assertIsNone(gw._state["error"])  # disconnect() settles it, not us

    def test_stale_provider_in_state_file_falls_back_to_auto(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _runner = make_gateway(tmp)
            gw.ovpn_dir.mkdir(parents=True, exist_ok=True)
            gw.state_file.write_text('{"requested_provider": "removed-provider"}', encoding="utf-8")
            gw2, _r = make_gateway(tmp)
            self.assertIsNone(gw2._requested_provider)
            self.assertTrue(gw2.status()["auto_provider"])


class TestEgressCheckDoesNotHoldTheLock(unittest.TestCase):
    def _connected(self, tmp):
        gw, runner = make_gateway(tmp)
        gw.bootstrap()
        with mock.patch.object(vpn_providers, "fetch_all_servers",
                               return_value=([make_server("riseup", "198.51.100.10")], {})), \
                mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
            self.assertTrue(gw.connect(country="US", timeout=5.0)["running"])
        return gw, runner

    def test_disconnect_is_not_held_up_by_a_slow_egress_check(self):
        import threading
        import time

        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected(tmp)
            probing, release = threading.Event(), threading.Event()

            def slow_probe():
                probing.set()
                release.wait(10)
                return US_GEO

            gw._egress_probe = slow_probe
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                poll = threading.Thread(target=lambda: gw.status(check_egress=True), daemon=True)
                poll.start()
                self.assertTrue(probing.wait(5))
                started = time.monotonic()
                snap = gw.disconnect_async(delay=60)  # the worker never runs during the test
                took = time.monotonic() - started
                release.set()
                poll.join(5)
            self.assertLess(took, 1.0)
            self.assertTrue(snap["disconnecting"])
            # The probe answered for a tunnel the user is tearing down: not stored.
            self.assertEqual(gw._state["ip"], "")

    def test_egress_check_updates_a_live_tunnel(self):
        import dataclasses

        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = self._connected(tmp)
            gw._egress_probe = lambda: dataclasses.replace(US_GEO, ip="203.0.113.9")
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                st = gw.status(check_egress=True)
            self.assertEqual(st["ip"], "203.0.113.9")


_PARTIAL_WRITE_SCRIPT = r"""
import json, resource, signal, sys, tempfile
sys.path[:0] = [sys.argv[1], sys.argv[2]]
from test_linux_gateway import make_gateway
from us_proxy import linux_gateway
tmp = sys.argv[3]
gw, _ = make_gateway(tmp)
gw._relay_auto_connect_blocked = True
gw._save_state()
secret = gw.tunnel_dir / "relay_key"
linux_gateway._write_private(secret, "k" * 64 + "\n")
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_FSIZE, (64, resource.RLIM_INFINITY))  # the disk fills up
gw._state["status_detail"] = "x" * 200
gw._save_state()
try:
    linux_gateway._write_private(secret, "n" * 128 + "\n")
    print("write unexpectedly succeeded")
except OSError:
    pass
"""


class TestStateSurvivesAFailedWrite(unittest.TestCase):
    """A full disk or power cut mid-write must leave the previous file whole."""

    @unittest.skipUnless(hasattr(__import__("os"), "fork"), "POSIX only")
    def test_partial_writes_keep_the_old_files(self):
        import subprocess
        import sys
        from pathlib import Path

        repo = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            res = subprocess.run(
                [sys.executable, "-c", _PARTIAL_WRITE_SCRIPT, str(repo), str(repo / "tests"), tmp],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("unexpectedly", res.stdout)
            gw, _ = make_gateway(tmp)
            self.assertTrue(gw._relay_auto_connect_blocked)  # gateway.state still parses
            self.assertEqual((Path(tmp) / "tunnel" / "relay_key").read_text(), "k" * 64 + "\n")
            leftovers = [p.name for p in Path(tmp).rglob(".*.tmp")]
            self.assertEqual(leftovers, [])


class TestBootWithAStaleProvider(unittest.TestCase):
    def test_boot_auto_connect_with_a_removed_provider_dials_auto(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _runner = make_gateway(tmp)
            gw._schedule.update({"auto_connect": {"enabled": True, "country": "US"}})
            # Written by an older version whose provider list had this id.
            gw._schedule._data["auto_connect"]["provider"] = "removed-provider"
            seen = {}

            def fake_connect(**kwargs):
                seen.update(kwargs)
                return {}

            with mock.patch.object(gw, "connect", side_effect=fake_connect):
                gw.bootstrap()  # must not raise
                gw._async_thread.join(5)
            self.assertEqual(seen["country"], "US")
            self.assertIsNone(seen["provider"])


class TestForkFailuresAreNotVerdicts(unittest.TestCase):
    """Under pids_limit a fork can be refused (EAGAIN) or a tool can hang:
    status must still answer and a disconnect must still finish."""

    def test_status_answers_and_keeps_the_tunnel_when_ip_cannot_run(self):
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            with mock.patch.object(vpn_providers, "fetch_all_servers",
                                   return_value=([make_server("riseup", "198.51.100.10")], {})), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                self.assertTrue(gw.connect(country="US", timeout=5.0)["running"])
            for exc in (BlockingIOError(11, "Resource temporarily unavailable"),
                        subprocess.TimeoutExpired(["ip"], 15)):
                with self.subTest(exc=type(exc).__name__):
                    def refused(argv, **_kw):
                        raise exc

                    gw._runner = refused
                    try:
                        with mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                            st = gw.status()
                    finally:
                        gw._runner = runner
                    self.assertTrue(st["running"])
                    self.assertTrue(gw._state["running"])
                    self.assertIsNotNone(gw._history.active)  # session not ended as "dropped"

    def test_home_disconnect_finishes_when_iptables_cannot_fork(self):
        from tests.test_linux_gateway import clean_home_env, make_home_gateway

        clean_home_env(self)
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner, _box = make_home_gateway(tmp)
            gw.bootstrap()
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                self.assertTrue(gw.connect(country="KH")["running"])
            real = gw._runner

            def no_counters(argv, **kw):
                if argv[:2] == ["iptables", "-nvx"]:
                    raise BlockingIOError(11, "Resource temporarily unavailable")
                return real(argv, **kw)

            gw._runner = no_counters
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                st = gw.disconnect()
            self.assertFalse(st["running"])
            self.assertFalse(st["disconnecting"])
            self.assertIsNone(gw._history.active)


class TestRelayOutdatedExpires(unittest.TestCase):
    def test_flag_clears_once_the_old_profile_stops_connecting(self):
        import os

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"FREEVPN_SETUP_VERSION": ""}):
            gw, _runner = make_gateway(tmp, relay_host="relay.example.com")
            gw.record_relay_event("connect", profile_version=1)
            self.assertIs(gw.status()["relay_profile_outdated"], True)
            gw.record_relay_event("disconnect")
            # The phone deleted the v1 profile and moved to Hiddify: no relay
            # CONNECT (current or not) ever comes again.
            later = time_now() + linux_gateway.RELAY_OUTDATED_WINDOW + 1
            with mock.patch.object(linux_gateway.time, "time", return_value=later):
                self.assertIs(gw.status()["relay_profile_outdated"], False)
            # Still connecting with the old profile: flagged again at once.
            with mock.patch.object(linux_gateway.time, "time", return_value=later):
                gw.record_relay_event("connect", profile_version=1)
                self.assertIs(gw.status()["relay_profile_outdated"], True)


def time_now() -> float:
    import time

    return time.time()


class TestDeadRelayTunnelsAreForgotten(unittest.TestCase):
    """freevpn-relay dying with tunnels open never reports their disconnects."""

    def _restart_relay(self, gw):
        proc = mock.Mock()
        proc.poll.return_value = None
        with mock.patch.object(gw, "_runner", linux_gateway._default_runner), \
                mock.patch.object(linux_gateway.shutil, "which", return_value="/usr/local/bin/freevpn-relay"), \
                mock.patch.object(linux_gateway.subprocess, "Popen", return_value=proc), \
                mock.patch.object(linux_gateway, "_tcp_reachable", return_value=True):
            gw._relay_proc = None  # the old process exited
            gw._ensure_relay()

    def test_restart_drops_the_dead_relays_tunnels_only(self):
        from tests.test_apple_relay import _relay_gateway

        with tempfile.TemporaryDirectory() as tmp:
            gw, _runner = _relay_gateway(tmp)
            gw.bootstrap()
            for _ in range(3):
                gw.record_relay_event("connect", profile_version=2)
            gw.record_tunnel_connect(source="ws")  # a Quick Tunnel splice, still open
            self.assertEqual(gw.tunnel_stats()["tunnel_active_conns"], 4)

            self._restart_relay(gw)

            self.assertEqual(gw.tunnel_stats()["tunnel_active_conns"], 1)
            # A late disconnect for a tunnel the dead relay owned cannot eat the ws splice.
            gw.record_relay_event("disconnect")
            self.assertEqual(gw.tunnel_stats()["tunnel_active_conns"], 1)
            gw.record_tunnel_disconnect()
            self.assertEqual(gw.tunnel_stats()["tunnel_active_conns"], 0)
            # With the VPN off and the phone quiet, the direct notice clears.
            later = time_now() + linux_gateway.DIRECT_TRAFFIC_WINDOW + 1
            self.assertFalse(gw._phone_direct_active(vpn_off=True, now=later))


    def test_restart_between_relay_and_tunnel_bookkeeping_keeps_them_in_step(self):
        # freevpn-relay dies while a CONNECT event is being counted: the
        # restart's forget must not land between the relay count and the
        # tunnel count, or the tunnel count stays one too high forever.
        from tests.test_apple_relay import _relay_gateway

        with tempfile.TemporaryDirectory() as tmp:
            gw, _runner = _relay_gateway(tmp)
            gw.bootstrap()
            gw.record_relay_event("connect", profile_version=2)
            real = gw.record_tunnel_connect

            def forget_first(**kw):
                gw._forget_relay_tunnels()  # _relay_watch on the scheduler thread
                real(**kw)

            with mock.patch.object(gw, "record_tunnel_connect", side_effect=forget_first):
                gw.record_relay_event("connect", profile_version=2)
            gw.record_relay_event("disconnect")
            self.assertEqual(gw.tunnel_stats()["tunnel_active_conns"], 0)
            self.assertEqual(gw._relay_active_conns, 0)


class TestRelayReportsItsOpenTunnels(unittest.TestCase):
    """A lost relay connect/disconnect event self-corrects: each event carries
    the relay's own open-tunnel count (``active``)."""

    def _gateway(self, tmp):
        from tests.test_apple_relay import _relay_gateway

        gw, _runner = _relay_gateway(tmp)
        gw.bootstrap()
        return gw

    def test_lost_disconnect_is_corrected_by_the_next_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw = self._gateway(tmp)
            gw.record_tunnel_connect(source="ws")  # a Quick Tunnel splice
            gw.record_relay_event("connect", profile_version=2, active=1)
            gw.record_relay_event("connect", profile_version=2, active=2)
            # The disconnect bringing it to 1 was dropped (queue full, POST timed out).
            gw.record_relay_event("connect", profile_version=2, active=2)
            self.assertEqual(gw._relay_active_conns, 2)
            self.assertEqual(gw.tunnel_stats()["tunnel_active_conns"], 3)
            gw.record_relay_event("disconnect", active=0)  # another one was lost too
            self.assertEqual(gw._relay_active_conns, 0)
            self.assertEqual(gw.tunnel_stats()["tunnel_active_conns"], 1)  # the splice stays

    def test_lost_connect_is_corrected_by_the_disconnect(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw = self._gateway(tmp)
            gw.record_relay_event("connect", profile_version=2, active=2)  # the first was lost
            gw.record_relay_event("disconnect", active=1)
            gw.record_relay_event("disconnect", active=0)
            self.assertEqual(gw.tunnel_stats()["tunnel_active_conns"], 0)

    def test_count_only_activity_resyncs_without_looking_like_traffic(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw = self._gateway(tmp)
            gw.record_relay_event("connect", profile_version=2, active=1)
            # The relay's disconnect POST failed; its resync heartbeat arrives later.
            later = time_now() + linux_gateway.TUNNEL_ACTIVITY_WINDOW + 1
            with mock.patch.object(linux_gateway.time, "time", return_value=later - 1):
                last = gw.tunnel_stats()["tunnel_last_activity"]
                gw.record_relay_event("activity", active=0)
            stats = gw.tunnel_stats()
            self.assertEqual(stats["tunnel_active_conns"], 0)
            self.assertEqual(stats["tunnel_last_activity"], last)  # no fake activity
            with mock.patch.object(linux_gateway.time, "time", return_value=later):
                self.assertFalse(gw.tunnel_stats()["tunnel_connected"])

    def test_events_without_a_count_keep_the_old_behaviour(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw = self._gateway(tmp)
            gw.record_relay_event("connect", profile_version=2)
            gw.record_relay_event("activity", rx=10, tx=20)
            self.assertEqual(gw.tunnel_stats()["tunnel_active_conns"], 1)
            gw.record_relay_event("disconnect")
            self.assertEqual(gw.tunnel_stats()["tunnel_active_conns"], 0)

    def test_bad_counts_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw = self._gateway(tmp)
            for bad in (-1, True, 1.5, "2", linux_gateway.RELAY_ACTIVE_MAX + 1):
                with self.subTest(active=bad), self.assertRaisesRegex(ValueError, "active"):
                    gw.record_relay_event("connect", active=bad)
            self.assertEqual(gw.tunnel_stats()["tunnel_active_conns"], 0)


if __name__ == "__main__":
    unittest.main()
