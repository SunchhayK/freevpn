"""Backend bookkeeping found in the Dec 2026 stuck-connect evidence.

* ``vpn status`` after a tunnel went down must describe the last tunnel
  coherently: its country next to its relay, never the default country next
  to another country's relay.
* A ``vpn stop`` that finds nothing running must not rewrite the previous
  stop's reason as ``lost``: the app reads ``lost`` as a drop and
  auto-reconnects a tunnel the user had stopped.

Offline like ``test_vpn_sessions``: privileged batches go to a recording fake
and OpenVPN is a pid file plus a patched ``_pid_alive``.
"""

from __future__ import annotations

import base64
import io
import json
import os
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from us_proxy import cli, geo, vpn_backend, vpngate

FAKE_OPENVPN = "/opt/homebrew/sbin/openvpn"
JP_GEO = geo.GeoInfo(ip="219.100.37.239", country="Japan", country_code="JP", city="Chiyoda City")
US_GEO = geo.GeoInfo(ip="47.185.19.135", country="United States", country_code="US", city="Fort Worth")


def vpn_server(ip: str = "219.100.37.109", country: str = "JP") -> vpngate.VpnGateServer:
    text = (
        "client\ndev tun\nproto tcp\n"
        f"remote {ip} 443\n"
        "nobind\ncipher AES-128-CBC\nauth SHA1\n"
        "<ca>\nCA-BLOCK\n</ca>\n<cert>\nCERT-BLOCK\n</cert>\n<key>\nKEY-BLOCK\n</key>\n"
    )
    return vpngate.VpnGateServer(
        hostname="public-vpn-153",
        ip=ip,
        score=100,
        ping=10,
        speed=8_000_000,
        country_short=country,
        config_base64=base64.b64encode(text.encode()).decode(),
    )


class FakeRunner:
    def __init__(self, on_run=None) -> None:
        self.calls = []
        self._on_run = on_run

    def __call__(self, commands):
        batch = [list(command) for command in commands]
        self.calls.append(batch)
        if self._on_run is not None:
            self._on_run(batch)
        return SimpleNamespace(returncode=0, stdout="", stderr="")


class BackendCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.alive = {"pid": True}

    def _backend(self, geo_info=JP_GEO, country="JP", **kwargs):
        holder = {}

        def on_run(batch):
            text = " ".join(" ".join(command) for command in batch)
            if FAKE_OPENVPN in text:
                self.alive["pid"] = True
                holder["backend"].pid_file.write_text("4242\n")
            elif "-TERM 4242" in text:
                self.alive["pid"] = False

        runner = FakeRunner(on_run=on_run)
        backend = vpn_backend.VpnBackend(
            state_dir=self.tmp,
            runner=runner,
            geo_lookup=lambda **kw: geo_info,
            openvpn=FAKE_OPENVPN,
            country=country,
            killswitch=kwargs.pop("killswitch", False),
            outcome_recorder=lambda *a, **k: None,
            **kwargs,
        )
        holder["backend"] = backend
        self._patches(backend)
        return backend, runner

    def _patches(self, backend):
        patchers = (
            mock.patch.object(vpn_backend, "_pid_alive", side_effect=lambda pid: self.alive["pid"]),
            mock.patch.object(vpn_backend, "_process_comm", return_value=FAKE_OPENVPN),
            mock.patch.object(backend, "_apply_leak_protection", return_value=None),
            mock.patch.object(backend, "current_remote", return_value="219.100.37.109:443"),
        )
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def _status_json(self, backend, *argv):
        """``vpn status --json`` answered by ``backend`` (a real one on tmp)."""
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                code = cli.main(["vpn", "status", "--no-egress", "--json", *argv])
        return code, json.loads(out.getvalue())


class TestStatusAfterTheTunnelWentDown(BackendCase):
    def test_a_stopped_jp_tunnel_reports_jp_next_to_its_jp_relay(self):
        backend, _ = self._backend()
        result = backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.assertTrue(result["running"], result.get("error"))
        self.assertTrue(backend.stop(timeout=0.0))
        code, payload = self._status_json(backend)
        self.assertEqual(code, 0)
        self.assertFalse(payload["running"])
        self.assertEqual(payload["server"], "219.100.37.109")
        self.assertEqual(payload["country"], "JP", "the relay is in JP, so is the last tunnel")
        self.assertEqual(payload["country_name"], "Japan")
        self.assertEqual(payload["stop_reason"], "stopped")

    def test_a_lost_jp_tunnel_reports_jp(self):
        """The evidence case: OpenVPN gone, state still says running for JP."""
        backend, _ = self._backend()
        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.alive["pid"] = False
        _, payload = self._status_json(backend)
        self.assertFalse(payload["running"])
        self.assertEqual(payload["country"], "JP")
        self.assertEqual(payload["server"], "219.100.37.109")

    def test_a_stopped_us_tunnel_reports_us_even_when_asked_about_jp(self):
        backend, _ = self._backend(geo_info=US_GEO, country="US")
        backend.start(servers=[vpn_server("1.1.1.1", "US")], timeout=0.05, poll_interval=0.0)
        self.assertTrue(backend.stop(timeout=0.0))
        _, payload = self._status_json(backend, "--country", "JP")
        self.assertEqual(payload["server"], "1.1.1.1")
        self.assertEqual(payload["country"], "US")

    def test_no_tunnel_ever_reports_the_requested_country_and_no_relay(self):
        backend, _ = self._backend()
        _, payload = self._status_json(backend, "--country", "JP")
        self.assertEqual(payload["server"], "")
        self.assertEqual(payload["country"], "JP")
        self.assertEqual(payload["stop_reason"], "")


class TestRedundantStopKeepsTheStopReason(BackendCase):
    def test_a_second_stop_does_not_turn_stopped_into_lost(self):
        backend, _ = self._backend()
        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.assertTrue(backend.stop(timeout=0.0))
        first = backend.read_state()
        self.assertEqual(first["stop_reason"], "stopped")
        time.sleep(0.01)
        self.assertFalse(backend.stop(timeout=0.0), "nothing was running")
        second = backend.read_state()
        self.assertEqual(second["stop_reason"], "stopped")
        self.assertEqual(second["stopped_at"], first["stopped_at"])
        status = backend.status(check_egress=False)
        self.assertEqual(status["stop_reason"], "stopped")
        (entry,) = backend.sessions.entries()
        self.assertEqual(entry["end_reason"], "stopped")

    def test_a_rollback_reason_survives_a_later_stop(self):
        backend, _ = self._backend(geo_info=US_GEO)  # JP target, US exit: rollback
        result = backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.assertFalse(result["running"])
        self.assertEqual(backend.read_state()["stop_reason"], "rollback")
        self.alive["pid"] = False  # the live rollback's launchd batch ends it
        backend.stop(timeout=0.0)
        self.assertEqual(backend.read_state()["stop_reason"], "rollback")

    def test_a_tunnel_that_died_unrecorded_is_still_recorded_as_lost(self):
        backend, _ = self._backend()
        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.alive["pid"] = False
        self.assertFalse(backend.stop(timeout=0.0))
        state = backend.read_state()
        self.assertEqual(state["stop_reason"], "lost")
        (entry,) = backend.sessions.entries()
        self.assertEqual(entry["end_reason"], "lost")

    def test_a_redundant_stop_still_runs_a_pending_kill_switch_removal(self):
        backend, runner = self._backend()
        backend.write_state(
            {
                "running": False,
                "stop_reason": "rollback",
                "stopped_at": 1.0,
                "firewall": False,
                "firewall_cleanup_pending": True,
                "service": "Wi-Fi",
                "dns": "1.1.1.1",
                "dns_previous": ["192.168.1.1"],
            }
        )
        self.alive["pid"] = False
        with mock.patch.object(backend, "_restore_resolvers", return_value=True):
            backend.stop(timeout=0.0)
        self.assertTrue(any("-F rules" in json.dumps(b) for b in runner.calls))
        state = backend.read_state()
        self.assertNotIn("firewall_cleanup_pending", state)
        self.assertEqual(state["stop_reason"], "rollback")


class TestStaleMarkersAfterAReboot(BackendCase):
    def test_a_stop_request_stamped_in_the_future_does_not_cancel_starts(self):
        backend, _ = self._backend()
        backend.ensure_state_dir()
        backend.stop_request_file.write_text(
            json.dumps({"token": "x", "at": time.time() + 3600}), encoding="utf-8"
        )
        result = backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.assertTrue(result["running"], result.get("error"))
        self.assertFalse(result.get("cancelled"))

    def test_a_fresh_stop_request_still_cancels(self):
        backend, _ = self._backend()
        backend.ensure_state_dir()
        backend.stop_request_file.write_text(
            json.dumps({"token": "x", "at": time.time() + 1.0}), encoding="utf-8"
        )
        with self.assertRaises(vpn_backend.VpnStartCancelled):
            backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)

    def test_an_old_stop_request_left_behind_is_ignored(self):
        backend, _ = self._backend()
        backend.ensure_state_dir()
        backend.stop_request_file.write_text(
            json.dumps({"token": "x", "at": time.time() - 86400}), encoding="utf-8"
        )
        result = backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.assertTrue(result["running"], result.get("error"))

    def test_a_pid_file_from_before_the_boot_is_not_ours(self):
        backend, _ = self._backend()
        backend.ensure_state_dir()
        backend.pid_file.write_text("4242\n")
        old = time.time() - 7200
        os.utime(backend.pid_file, (old, old))
        boot = str(int(time.time() - 3600))
        with mock.patch.object(vpn_backend, "_boot_id", return_value=boot):
            self.assertIsNone(backend.read_pid())
            self.assertIsNone(backend.running_pid())
            # A stop no longer refuses over a stranger's pid; it records the
            # tunnel as gone and runs the teardown.
            backend.write_state({"running": True, "pid": 4242, "server": "1.2.3.4"})
            self.assertFalse(backend.stop(timeout=0.0))
        self.assertEqual(backend.read_state()["stop_reason"], "lost")

    def test_a_pid_file_from_this_boot_is_read(self):
        backend, _ = self._backend()
        backend.ensure_state_dir()
        backend.pid_file.write_text("4242\n")
        with mock.patch.object(vpn_backend, "_boot_id", return_value=str(int(time.time() - 3600))):
            self.assertEqual(backend.read_pid(), 4242)
        fresh, _ = self._backend()
        with mock.patch.object(vpn_backend, "_boot_id", return_value=""):
            self.assertEqual(fresh.read_pid(), 4242, "unknown boot time skips the check")


class TestReconnectingTunnel(BackendCase):
    RECONNECTING = (
        "1797497378,CONNECTED,SUCCESS,10.239.29.193,219.100.37.109,443,,\n"
        "1797497381,RECONNECTING,connection-reset,,,,,\n"
        "END\n"
    )

    def test_state_parsing(self):
        self.assertEqual(vpn_backend._tunnel_state(self.RECONNECTING), "RECONNECTING")
        self.assertEqual(
            vpn_backend._tunnel_state(">STATE:1797497378,CONNECTED,SUCCESS,10.8.0.6,1.2.3.4,1194,,\nEND"),
            "CONNECTED",
        )
        self.assertEqual(vpn_backend._tunnel_state(""), "")
        self.assertEqual(vpn_backend._tunnel_state("ERROR: unknown command\n"), "")

    def test_a_live_pid_that_is_reconnecting_is_not_reported_as_verified(self):
        backend, _ = self._backend()
        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.assertEqual(backend.read_state()["egress"], vpn_backend.EGRESS_US)
        with mock.patch.object(backend, "_management_state", return_value=self.RECONNECTING):
            status = backend.status(check_egress=False)
        self.assertTrue(status["running"], "OpenVPN is alive and may recover")
        self.assertEqual(status["tunnel_state"], "RECONNECTING")
        self.assertEqual(status["egress"], vpn_backend.EGRESS_UNKNOWN)
        self.assertIn("RECONNECTING", status["warning"])
        _, payload = self._status_json_with(backend, self.RECONNECTING)
        self.assertEqual(payload["tunnel_state"], "RECONNECTING")
        self.assertEqual(payload["egress"], vpn_backend.EGRESS_UNKNOWN)

    def test_a_connected_tunnel_keeps_its_verdict(self):
        backend, _ = self._backend()
        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        answer = "1797497378,CONNECTED,SUCCESS,10.239.29.193,219.100.37.109,443,,\nEND\n"
        with mock.patch.object(backend, "_management_state", return_value=answer):
            status = backend.status(check_egress=False)
        self.assertEqual(status["tunnel_state"], "CONNECTED")
        self.assertEqual(status["egress"], vpn_backend.EGRESS_US)
        self.assertNotIn("warning", status)

    def _status_json_with(self, backend, answer):
        with mock.patch.object(backend, "_management_state", return_value=answer):
            return self._status_json(backend)


class TestLockBusy(BackendCase):
    def test_a_lock_held_elsewhere_raises_lock_busy(self):
        if vpn_backend.fcntl is None:  # pragma: no cover - POSIX only
            self.skipTest("flock unavailable")
        backend, _ = self._backend()
        backend.ensure_state_dir()
        with open(backend.lock_file, "a+") as handle:
            vpn_backend.fcntl.flock(handle.fileno(), vpn_backend.fcntl.LOCK_EX)
            with self.assertRaises(vpn_backend.VpnLockBusy):
                with backend._lifecycle_lock(timeout=0.0):
                    pass


if __name__ == "__main__":
    unittest.main()
