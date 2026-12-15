"""Session history, favorites, lifecycle locking and the ``vpn-*`` extras.

Everything here is offline: privileged batches go to a recording fake, the
OpenVPN process is a pid file plus a patched ``_pid_alive``, and the only
sockets are AF_UNIX listeners inside a temporary directory.
"""

from __future__ import annotations

import base64
import io
import json
import socket
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

try:
    import fcntl
except ImportError:  # pragma: no cover - POSIX only
    fcntl = None  # type: ignore[assignment]

from us_proxy import cli, geo, session_log, vpn_backend, vpngate
from us_proxy.commands import vpn_ext

FAKE_OPENVPN = "/opt/homebrew/sbin/openvpn"
US_GEO = geo.GeoInfo(
    ip="47.185.19.135", country="United States", country_code="US", city="Fort Worth"
)
DE_GEO = geo.GeoInfo(ip="203.0.113.5", country="Germany", country_code="DE", city="Berlin")

STATUS_ANSWER = (
    "OpenVPN STATISTICS\n"
    "Updated,2026-12-13 10:00:00\n"
    "TUN/TAP read bytes,2048\n"
    "TUN/TAP write bytes,8192\n"
    "TCP/UDP read bytes,9999\n"
    "TCP/UDP write bytes,3333\n"
    "Auth read bytes,8192\n"
    "END\n"
)


def vpn_server(ip: str = "1.1.1.1") -> vpngate.VpnGateServer:
    text = (
        "client\ndev tun\nproto udp\n"
        f"remote {ip} 1194\n"
        "nobind\ncipher AES-128-CBC\nauth SHA1\n"
        "<ca>\nCA-BLOCK\n</ca>\n<cert>\nCERT-BLOCK\n</cert>\n<key>\nKEY-BLOCK\n</key>\n"
    )
    return vpngate.VpnGateServer(
        hostname=f"vpn-{ip}",
        ip=ip,
        score=100,
        ping=10,
        speed=8_000_000,
        country_short="US",
        config_base64=base64.b64encode(text.encode()).decode(),
    )


class FakeRunner:
    """Records privileged batches; ``on_run`` plays the part of OpenVPN."""

    def __init__(self, on_run=None) -> None:
        self.calls = []
        self._on_run = on_run

    def __call__(self, commands):
        batch = [list(command) for command in commands]
        self.calls.append(batch)
        if self._on_run is not None:
            self._on_run(batch)
        return SimpleNamespace(returncode=0, stdout="", stderr="")


class Clock:
    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


# ---------------------------------------------------------------------------
# session_log.SessionLog
# ---------------------------------------------------------------------------


class TestSessionLog(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.clock = Clock()
        self.log = session_log.SessionLog(self.dir, clock=self.clock)

    def test_open_then_close_records_duration_bytes_and_reason(self):
        entry = self.log.open(country="SG", provider="vpngate", server="1.2.3.4", pid=42)
        self.assertEqual(self.log.current()["id"], entry["id"])
        self.clock.now += 90.5
        closed = self.log.close("stopped", bytes_in=1000, bytes_out=200, detail="bye")
        self.assertEqual(closed["end_reason"], "stopped")
        self.assertEqual(closed["duration_s"], 90.5)
        self.assertEqual((closed["bytes_in"], closed["bytes_out"]), (1000, 200))
        self.assertEqual(closed["detail"], "bye")
        self.assertIsNone(self.log.current())
        self.assertIsNone(self.log.close("stopped"), "nothing left open")

    def test_opening_a_second_session_closes_the_leftover_as_lost(self):
        first = self.log.open(country="US")
        self.clock.now += 10
        second = self.log.open(country="JP")
        newest, oldest = self.log.entries()
        self.assertEqual(newest["id"], second["id"])
        self.assertEqual(oldest["id"], first["id"])
        self.assertEqual(oldest["end_reason"], "lost")
        self.assertEqual(oldest["duration_s"], 10.0)
        self.assertIsNone(newest["ended_at"])

    def test_history_is_capped_at_max_sessions(self):
        log = session_log.SessionLog(self.dir, clock=self.clock, max_sessions=5)
        ids = []
        for _ in range(8):
            ids.append(log.open(country="US")["id"])
            self.clock.now += 1
            log.close("stopped")
        entries = log.entries()
        self.assertEqual(len(entries), 5)
        self.assertEqual([e["id"] for e in entries], list(reversed(ids[-5:])))
        self.assertEqual(session_log.MAX_SESSIONS, 200)

    def test_default_cap_is_max_sessions(self):
        rows = [
            {"id": str(i), "country": "US", "started_at": i, "ended_at": i + 1}
            for i in range(session_log.MAX_SESSIONS + 30)
        ]
        session_log.atomic_write_json(self.log.path, rows)
        self.log.open(country="US")
        self.assertEqual(len(self.log.entries()), session_log.MAX_SESSIONS)

    def test_entries_limit(self):
        for _ in range(4):
            self.log.open(country="US")
        self.assertEqual(len(self.log.entries(limit=2)), 2)
        self.assertEqual(len(self.log.entries(limit=0)), 0)
        self.assertEqual(len(self.log.entries()), 4)

    def test_summary_totals(self):
        self.log.open(country="US", started_at=100.0)
        self.log.close("stopped", ended_at=160.0, bytes_in=1_000, bytes_out=10)
        self.log.open(country="SG", started_at=200.0)
        self.log.close("rotated", ended_at=230.0, bytes_in=500, bytes_out=5)
        self.log.open(country="SG", started_at=300.0)
        self.log.update_bytes(70, 7)
        summary = self.log.summary(now=320.0)
        self.assertEqual(summary["sessions"], 3)
        self.assertEqual(summary["open"], 1)
        self.assertEqual(summary["duration_s"], 60.0 + 30.0 + 20.0)
        self.assertEqual(summary["bytes_in"], 1_570)
        self.assertEqual(summary["bytes_out"], 22)
        self.assertEqual(summary["end_reasons"], {"stopped": 1, "rotated": 1})
        self.assertEqual(summary["countries"], {"US": 1, "SG": 2})

    def test_update_bytes_only_moves_forward(self):
        self.log.open(country="US")
        self.log.update_bytes(500, 50)
        self.log.update_bytes(100, 10)
        current = self.log.current()
        self.assertEqual((current["bytes_in"], current["bytes_out"]), (500, 50))
        closed = self.log.close("stopped", bytes_in=300, bytes_out=None)
        self.assertEqual((closed["bytes_in"], closed["bytes_out"]), (500, 50))

    def test_corrupt_or_wrong_shaped_file_reads_as_empty(self):
        for payload in ("{not json", "42", '"text"', '[1, "x", null]'):
            with self.subTest(payload=payload):
                self.log.path.write_text(payload, encoding="utf-8")
                self.assertEqual(self.log.entries(), [])
                self.assertIsNone(self.log.current())
                self.assertEqual(self.log.summary()["sessions"], 0)
                entry = self.log.open(country="US")
                self.assertEqual(self.log.current()["id"], entry["id"])

    def test_dict_wrapped_file_is_accepted(self):
        self.log.path.write_text(
            json.dumps({"sessions": [{"id": "a", "country": "US", "started_at": 1}]}),
            encoding="utf-8",
        )
        self.assertEqual(self.log.current()["id"], "a")

    def test_bad_started_at_falls_back_to_the_clock(self):
        entry = self.log.open(country="US", started_at="not-a-number")  # type: ignore[arg-type]
        self.assertEqual(entry["started_at"], self.clock.now)

    def test_clear(self):
        self.log.open(country="US")
        self.log.open(country="US")
        self.assertEqual(self.log.clear(), 2)
        self.assertEqual(self.log.entries(), [])
        self.assertEqual(self.log.clear(), 0)

    def test_unwritable_directory_never_raises(self):
        blocker = self.dir / "file"
        blocker.write_text("x")
        log = session_log.SessionLog(blocker / "nested")
        entry = log.open(country="US")
        self.assertTrue(entry["id"])
        self.assertIsNone(log.close("stopped"))
        self.assertEqual(log.entries(), [])


# ---------------------------------------------------------------------------
# session_log.FavoritesStore
# ---------------------------------------------------------------------------


class TestFavoritesStore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = session_log.FavoritesStore(self._tmp.name, clock=Clock())

    def test_add_uppercases_and_deduplicates_by_moving_to_the_end(self):
        self.store.add("sg", "vpngate")
        self.store.add("JP")
        self.store.add("SG", "vpngate")
        rows = self.store.list()
        self.assertEqual(
            [(r["country"], r["provider"]) for r in rows],
            [("JP", ""), ("SG", "vpngate")],
        )

    def test_same_country_different_provider_are_distinct(self):
        self.store.add("US", "vpngate")
        self.store.add("US", "")
        self.assertEqual(len(self.store.list()), 2)

    def test_remove_by_index_and_country(self):
        self.store.add("US", "vpngate")
        self.store.add("US", "")
        self.store.add("JP")
        removed = self.store.remove("3")
        self.assertEqual(removed[0]["country"], "JP")
        self.assertEqual(self.store.remove("9"), [])
        self.assertEqual(self.store.remove("0"), [])
        removed = self.store.remove("us", provider="vpngate")
        self.assertEqual([(r["country"], r["provider"]) for r in removed], [("US", "vpngate")])
        removed = self.store.remove("US")
        self.assertEqual(len(removed), 1)
        self.assertEqual(self.store.list(), [])

    def test_resolve_by_one_based_index_and_country_code(self):
        self.store.add("SG", "vpngate")
        self.store.add("JP")
        self.assertEqual(self.store.resolve("1")["country"], "SG")
        self.assertEqual(self.store.resolve("2")["country"], "JP")
        self.assertIsNone(self.store.resolve("0"))
        self.assertIsNone(self.store.resolve("3"))
        self.assertEqual(self.store.resolve("jp")["country"], "JP")
        self.assertIsNone(self.store.resolve("DE"))

    def test_corrupt_file_reads_as_empty_and_is_repaired_by_add(self):
        self.store.path.write_text("[{broken", encoding="utf-8")
        self.assertEqual(self.store.list(), [])
        self.store.add("US")
        self.assertEqual(len(self.store.list()), 1)

    def test_capped_at_max_favorites(self):
        for i in range(session_log.MAX_FAVORITES + 5):
            self.store.add(f"C{i}")
        self.assertEqual(len(self.store.list()), session_log.MAX_FAVORITES)


# ---------------------------------------------------------------------------
# vpn_backend
# ---------------------------------------------------------------------------


class TestManagementBytes(unittest.TestCase):
    def test_prefers_tun_tap_rows(self):
        self.assertEqual(vpn_backend._management_bytes(STATUS_ANSWER), (8192, 2048))

    def test_falls_back_to_wire_counters(self):
        text = "TCP/UDP read bytes,100\nTCP/UDP write bytes,40\nEND\n"
        self.assertEqual(vpn_backend._management_bytes(text), (100, 40))

    def test_garbage_and_empty(self):
        self.assertEqual(vpn_backend._management_bytes(""), (0, 0))
        self.assertEqual(vpn_backend._management_bytes(None), (0, 0))  # type: ignore[arg-type]
        self.assertEqual(
            vpn_backend._management_bytes("TUN/TAP write bytes,abc\nnoise\n"), (0, 0)
        )
        self.assertEqual(
            vpn_backend._management_bytes("TUN/TAP write bytes,-5\nTUN/TAP read bytes,7"),
            (0, 7),
        )


class TestLifecycleLock(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.backend = vpn_backend.VpnBackend(state_dir=self._tmp.name, runner=FakeRunner())

    def test_reentrant_in_one_thread(self):
        with self.backend._lifecycle_lock(timeout=0.0):
            with self.backend._lifecycle_lock(timeout=0.0):
                self.assertEqual(self.backend._lock_depth, 2)
            self.assertEqual(self.backend._lock_depth, 1)
        self.assertEqual(self.backend._lock_depth, 0)
        self.assertTrue(self.backend.lock_file.exists())

    def test_another_thread_waits_instead_of_slipping_through(self):
        entered = threading.Event()
        release = threading.Event()
        errors = []

        def holder():
            with self.backend._lifecycle_lock():
                entered.set()
                release.wait(5)

        thread = threading.Thread(target=holder)
        thread.start()
        try:
            self.assertTrue(entered.wait(5))
            try:
                with self.backend._lifecycle_lock(timeout=0.05):
                    pass
            except vpn_backend.VpnBackendError as exc:
                errors.append(exc)
        finally:
            release.set()
            thread.join(5)
        self.assertEqual(len(errors), 1)
        self.assertIn("another us-proxy vpn command", str(errors[0]))
        with self.backend._lifecycle_lock(timeout=0.0):
            pass  # free again once the holder is done

    @unittest.skipIf(fcntl is None, "flock is POSIX only")
    def test_another_process_holding_the_file_lock_times_out(self):
        self.backend.ensure_state_dir()
        with open(self.backend.lock_file, "a+") as other:
            fcntl.flock(other.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(vpn_backend.VpnBackendError):
                with self.backend._lifecycle_lock(timeout=0.0):
                    pass  # pragma: no cover
            fcntl.flock(other.fileno(), fcntl.LOCK_UN)
        self.assertEqual(self.backend._lock_depth, 0)
        with self.backend._lifecycle_lock(timeout=0.0):
            pass

    def test_lock_is_released_after_an_exception(self):
        with self.assertRaises(RuntimeError):
            with self.backend._lifecycle_lock():
                raise RuntimeError("boom")
        self.assertEqual(self.backend._lock_depth, 0)
        with self.backend._lifecycle_lock(timeout=0.0):
            pass

    def test_unwritable_state_dir_runs_unlocked(self):
        blocker = Path(self._tmp.name) / "file"
        blocker.write_text("x")
        backend = vpn_backend.VpnBackend(state_dir=blocker / "sub", runner=FakeRunner())
        with backend._lifecycle_lock(timeout=0.0):
            self.assertEqual(backend._lock_depth, 1)


class StatusServer:
    """An AF_UNIX management socket that answers ``status`` like OpenVPN.

    It accepts a single client (OpenVPN's management interface serves one at
    a time) and records every byte that client sent.
    """

    def __init__(self, path: Path, answer: str = STATUS_ANSWER, backlog: int = 1) -> None:
        self.received = b""
        self.answer = answer.encode()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(path))
        self.listener.listen(backlog)
        self.listener.settimeout(5)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(2)
            buffer = b""
            while b"quit" not in buffer:
                try:
                    chunk = conn.recv(4096)
                except OSError:
                    break
                if not chunk:
                    break
                buffer += chunk
            self.received = buffer
            try:
                if b"status" in buffer:
                    conn.sendall(self.answer)
                if b"signal SIGTERM" in buffer:
                    conn.sendall(b"SUCCESS: signal SIGTERM thrown\n")
            except OSError:
                pass  # the client may hang up as soon as the stop is written

    def close(self) -> None:
        self.thread.join(5)
        self.listener.close()


class TestBackendSessions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.outcomes = []
        self.alive = {"pid": True}

    def _record(self, provider, server, **kwargs):
        self.outcomes.append({"provider": provider, "server": server, **kwargs})

    def _backend(self, geo_info=US_GEO, **kwargs):
        holder = {}

        def on_run(batch):
            # The launch batch brings "OpenVPN" up and writes its pid file;
            # the stop batch's kill ends it.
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
            killswitch=kwargs.pop("killswitch", False),
            outcome_recorder=self._record,
            **kwargs,
        )
        holder["backend"] = backend
        return backend, runner

    def _patches(self, backend):
        alive = mock.patch.object(
            vpn_backend, "_pid_alive", side_effect=lambda pid: self.alive["pid"]
        )
        comm = mock.patch.object(vpn_backend, "_process_comm", return_value=FAKE_OPENVPN)
        leak = mock.patch.object(backend, "_apply_leak_protection", return_value=None)
        remote = mock.patch.object(backend, "current_remote", return_value="1.1.1.1:1194")
        for patcher in (alive, comm, leak, remote):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_start_opens_a_session_and_records_a_success(self):
        backend, _runner = self._backend()
        self._patches(backend)
        result = backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.assertTrue(result["running"], result.get("error"))
        current = backend.sessions.current()
        self.assertIsNotNone(current)
        self.assertEqual(result["session_id"], current["id"])
        self.assertEqual(current["country"], "US")
        self.assertEqual(current["pid"], 4242)
        self.assertEqual(backend.read_state()["session_id"], current["id"])
        successes = [o for o in self.outcomes if o["success"]]
        self.assertEqual(len(successes), 1)
        self.assertIsNotNone(successes[0]["connect_ms"])

    def test_wrong_country_rolls_back_without_a_session_and_records_a_failure(self):
        backend, _runner = self._backend(geo_info=DE_GEO)
        self._patches(backend)
        result = backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.assertFalse(result["running"])
        self.assertNotIn("session_id", result)
        self.assertEqual(backend.sessions.entries(), [])
        failures = [o for o in self.outcomes if not o["success"]]
        self.assertEqual(len(failures), 1)
        self.assertTrue(failures[0]["reason"])

    def test_stop_closes_the_session_with_its_reason(self):
        backend, runner = self._backend()
        self._patches(backend)
        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.assertTrue(backend.stop(timeout=0.0))
        (entry,) = backend.sessions.entries()
        self.assertEqual(entry["end_reason"], "stopped")
        state = backend.read_state()
        self.assertFalse(state["running"])
        self.assertEqual(state["stop_reason"], "stopped")
        self.assertNotIn("session_id", state)
        self.assertGreaterEqual(len(runner.calls), 2)

    def test_stop_of_a_dead_tunnel_closes_the_session_as_lost(self):
        backend, _runner = self._backend()
        self._patches(backend)
        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        with mock.patch.object(vpn_backend, "_pid_alive", return_value=False):
            self.assertFalse(backend.stop(timeout=0.0))
        (entry,) = backend.sessions.entries()
        self.assertEqual(entry["end_reason"], "lost")

    def test_status_after_a_stop_reports_the_stop_reason(self):
        backend, _runner = self._backend()
        self._patches(backend)
        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        running = backend.status(check_egress=False)
        self.assertTrue(running["running"])
        self.assertEqual(running["stop_reason"], "")
        self.assertIsNone(running["stopped_at"])
        self.assertTrue(backend.stop(timeout=0.0))
        status = backend.status(check_egress=False)
        self.assertFalse(status["running"])
        self.assertEqual(status["stop_reason"], "stopped")
        self.assertIsInstance(status["stopped_at"], float)

    def test_status_after_a_crash_reports_no_stop_reason(self):
        """A tunnel that died on its own was never stopped, so it has no reason."""
        backend, _runner = self._backend()
        self._patches(backend)
        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.alive["pid"] = False  # OpenVPN exits without a stop() call
        status = backend.status(check_egress=False)
        self.assertFalse(status["running"])
        self.assertEqual(status["stop_reason"], "")
        self.assertIsNone(status["stopped_at"])

    def test_a_fresh_start_clears_the_previous_stop_reason(self):
        backend, _runner = self._backend()
        self._patches(backend)
        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.assertTrue(backend.stop(timeout=0.0))
        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        self.assertNotIn("stop_reason", backend.read_state())
        self.alive["pid"] = False
        status = backend.status(check_egress=False)
        self.assertEqual(status["stop_reason"], "")
        self.assertIsNone(status["stopped_at"])

    def test_status_json_passes_the_stop_reason_through(self):
        for reason, stopped_at in (("stopped", 1_234.5), ("", None)):
            with self.subTest(reason=reason):
                fake_backend = mock.Mock()
                fake_backend.status.return_value = {
                    "running": False,
                    "pid": None,
                    "egress": vpn_backend.EGRESS_DOWN,
                    "servers": [],
                    "stop_reason": reason,
                    "stopped_at": stopped_at,
                }
                with mock.patch.object(cli, "VpnBackend", return_value=fake_backend):
                    with redirect_stdout(io.StringIO()) as out:
                        code = cli.main(["vpn", "status", "--no-egress", "--json"])
                self.assertEqual(code, 0)
                payload = json.loads(out.getvalue())
                self.assertEqual(payload["stop_reason"], reason)
                self.assertEqual(payload["stopped_at"], stopped_at)

    def test_status_payload_defaults_the_stop_reason_when_absent(self):
        payload = cli._vpn_status_payload({"running": True, "pid": 4242})
        self.assertEqual(payload["stop_reason"], "")
        self.assertIsNone(payload["stopped_at"])

    # -- a drop, then a fresh start ---------------------------------------

    CRASHED_ARMED = {
        "running": True,
        "pid": 4242,
        "server": "1.1.1.1",
        "servers": [{"ip": "1.1.1.1", "port": 1194, "proto": "udp"}],
        "egress": vpn_backend.EGRESS_US,
        "firewall": True,
        "service": "Wi-Fi",
        "dns": "1.1.1.1",
        "tunnel_if": "utun4",
        "dns_previous": ["192.168.1.1"],
    }

    def _crash(self, backend, **overrides):
        """A tunnel that died without ``stop()``: its keys and anchor stay behind."""
        backend.write_state({**self.CRASHED_ARMED, **overrides})
        backend.pid_file.write_text("4242\n")
        self.alive["pid"] = False

    @staticmethod
    def _pfctl_batches(runner):
        return [batch for batch in runner.calls if "pfctl" in json.dumps(batch)]

    @staticmethod
    def _removal_batches(runner):
        """Privileged batches that flush the anchor (``pfctl -a ... -F rules``)."""
        return [batch for batch in runner.calls if "-F rules" in json.dumps(batch)]

    def test_a_failed_restart_after_a_drop_keeps_the_kill_switch_armed(self):
        backend, runner = self._backend(geo_info=DE_GEO, killswitch=True)
        self._patches(backend)
        self._crash(backend)
        result = backend.start(servers=[vpn_server("2.2.2.2")], timeout=0.05, poll_interval=0.0)
        self.assertFalse(result["running"])
        # The rollback never removed the anchor it did not install (the launch
        # only widened it for the new relay) ...
        self.assertEqual(self._removal_batches(runner), [])
        state = backend.read_state()
        self.assertFalse(state["running"])
        self.assertIs(state["firewall"], True)
        self.assertEqual(state["service"], "Wi-Fi")
        self.assertEqual(state["dns"], "1.1.1.1")
        self.assertEqual(state["dns_previous"], ["192.168.1.1"])
        self.assertEqual(state["stop_reason"], "rollback")
        self.assertIsInstance(state["stopped_at"], float)
        self.alive["pid"] = False  # the live rollback's launchd batch ends it
        status = backend.status(check_egress=False)
        self.assertIs(status["firewall"], True)
        self.assertEqual(status["stop_reason"], "rollback")
        # ... and because the state still says armed, a stop can remove it.
        with mock.patch.object(backend, "_restore_resolvers", return_value=True) as restore:
            backend.stop(timeout=0.0)
        self.assertEqual(len(self._removal_batches(runner)), 1)
        self.assertEqual(restore.call_args.args[0]["dns_previous"], ["192.168.1.1"])
        self.assertNotIn("firewall", backend.read_state())

    def test_a_restart_with_no_pid_after_a_drop_keeps_the_kill_switch_recorded(self):
        backend, runner = self._backend(killswitch=True)
        self._patches(backend)
        self._crash(backend)
        with mock.patch.object(backend, "_wait_for_pid", return_value=None):
            result = backend.start(servers=[vpn_server("2.2.2.2")], timeout=0.05, poll_interval=0.0)
        self.assertFalse(result["running"])
        self.assertEqual(self._removal_batches(runner), [])
        state = backend.read_state()
        self.assertIs(state["firewall"], True)
        self.assertEqual(state["dns_previous"], ["192.168.1.1"])

    def test_a_rollback_of_its_own_attempt_still_removes_the_anchor(self):
        """Only a leftover anchor is kept; a clean state still rolls back clean."""
        backend, runner = self._backend(geo_info=DE_GEO)
        self._patches(backend)
        self._crash(backend, firewall=False)
        backend.start(servers=[vpn_server("2.2.2.2")], timeout=0.05, poll_interval=0.0)
        state = backend.read_state()
        for key in vpn_backend.LEAK_PROTECTION_KEYS:
            self.assertNotIn(key, state)
        self.assertEqual(state["stop_reason"], "rollback")

    def test_a_restart_after_a_drop_restores_the_original_resolvers_on_stop(self):
        backend, _runner = self._backend()
        self._patches(backend)
        self._crash(backend, firewall=False)
        seen = {}

        def live_like(result):
            # What the live path does: capture only when nothing was carried.
            seen["previous"] = result.get("dns_previous")
            if result.get("dns_previous") is None:
                result["dns_previous"] = ["1.1.1.1"]  # the dead tunnel's resolver
            result.update({"service": "Wi-Fi", "dns": "1.1.1.1", "firewall": False})

        with mock.patch.object(backend, "_apply_leak_protection", side_effect=live_like):
            result = backend.start(servers=[vpn_server("2.2.2.2")], timeout=0.05, poll_interval=0.0)
        self.assertTrue(result["running"], result.get("error"))
        self.assertEqual(seen["previous"], ["192.168.1.1"])
        self.assertEqual(backend.read_state()["dns_previous"], ["192.168.1.1"])
        with mock.patch.object(backend, "_restore_resolvers", return_value=True) as restore:
            self.assertTrue(backend.stop(timeout=0.0))
        self.assertEqual(restore.call_args.args[0]["dns_previous"], ["192.168.1.1"])

    # -- start --json: ok follows the tunnel --------------------------------

    def _start_json(self, result, *argv):
        fake_backend = mock.Mock()
        fake_backend.start.return_value = result
        with mock.patch.object(cli.sys, "platform", "darwin"), \
                mock.patch.object(cli, "VpnBackend", return_value=fake_backend), \
                mock.patch.object(cli, "read_state", return_value={}), \
                mock.patch.object(cli, "disable_system_proxy", return_value={"service": "Wi-Fi"}):
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                code = cli.main(["vpn", "start", *argv, "--json"])
        return code, json.loads(out.getvalue())

    def test_start_json_skipped_servers_do_not_fail_a_verified_tunnel(self):
        code, payload = self._start_json(
            {
                "started": True,
                "running": True,
                "pid": 4242,
                "egress": vpn_backend.EGRESS_US,
                "firewall": True,
                "servers": [],
                "skipped": ["174.85.114.42: no OpenVPN config"],
                "warning": "Skipped 1 unusable server (174.85.114.42: no OpenVPN config)",
            }
        )
        self.assertEqual(code, 0)
        self.assertTrue(payload["ok"])
        self.assertIsNone(payload["error"])
        self.assertIsNone(payload["error_code"])
        self.assertIn("Skipped 1 unusable server", payload["warning"])

    def test_start_json_refused_for_another_country_is_not_ok(self):
        message = "a tunnel to US is already running; run './us-proxy vpn stop' before starting SG"
        code, payload = self._start_json(
            {
                "started": False,
                "running": True,
                "already_running": True,
                "pid": 4242,
                "egress": vpn_backend.EGRESS_DOWN,
                "servers": [],
                "warning": message,
                "error": message,
                "error_code": vpn_backend.ERROR_OTHER_TUNNEL_RUNNING,
            },
            "--country",
            "SG",
        )
        self.assertEqual(code, 1)
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["running"])
        self.assertEqual(payload["error_code"], "other_tunnel_running")
        self.assertEqual(payload["error"], message)

    def test_start_json_already_running_same_country_is_ok(self):
        code, payload = self._start_json(
            {
                "started": False,
                "running": True,
                "already_running": True,
                "pid": 4242,
                "egress": vpn_backend.EGRESS_US,
                "servers": [],
            }
        )
        self.assertEqual(code, 0)
        self.assertTrue(payload["ok"])
        self.assertIsNone(payload["warning"])

    def test_rotate_closes_as_rotated_and_opens_a_new_session(self):
        backend, _runner = self._backend()
        self._patches(backend)
        backend.start(servers=[vpn_server()], timeout=0.05, poll_interval=0.0)
        with mock.patch.object(backend, "list_servers", return_value=[vpn_server("2.2.2.2")]):
            result = backend.rotate(index_next=0, count=1, timeout=0.05, poll_interval=0.0)
        self.assertTrue(result["running"], result.get("error"))
        newest, oldest = backend.sessions.entries()
        self.assertEqual(oldest["end_reason"], "rotated")
        self.assertIsNone(newest["ended_at"])
        self.assertEqual(newest["id"], result["session_id"])

    def test_socket_stop_carries_the_byte_counters_on_one_connection(self):
        """Regression: the counters used to need a second management connection.

        OpenVPN serves one management client at a time; the extra ``status``
        connection made the SIGTERM connect fail and sent the stop down the
        privileged launchd path.
        """
        runner = FakeRunner()
        backend = vpn_backend.VpnBackend(state_dir=self.tmp, runner=runner)
        backend.sessions.open(country="US", pid=4242)
        backend.pid_file.write_text("4242\n")
        server = StatusServer(backend.socket_file)
        try:
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                self.assertTrue(backend.stop(timeout=0.2))
        finally:
            server.close()
        self.assertEqual(runner.calls, [])
        self.assertIn(b"status\n", server.received)
        self.assertIn(b"signal SIGTERM\n", server.received)
        (entry,) = backend.sessions.entries()
        self.assertEqual(entry["end_reason"], "stopped")
        self.assertEqual((entry["bytes_in"], entry["bytes_out"]), (8192, 2048))
        self.assertFalse(backend.pid_file.exists())

    def test_socket_stop_with_a_silent_listener_still_stops_quickly(self):
        runner = FakeRunner()
        backend = vpn_backend.VpnBackend(state_dir=self.tmp, runner=runner)
        backend.pid_file.write_text("4242\n")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(str(backend.socket_file))
        listener.listen(1)
        began = time.monotonic()
        with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
            self.assertTrue(backend.stop(timeout=0.0))
        self.assertLess(time.monotonic() - began, 1.0)
        accepted, _ = listener.accept()
        accepted.close()
        self.assertEqual(runner.calls, [])

    def test_stop_via_socket_without_status_sends_only_the_stop(self):
        backend = vpn_backend.VpnBackend(state_dir=self.tmp, runner=FakeRunner())
        server = StatusServer(backend.socket_file)
        try:
            self.assertTrue(backend._stop_via_socket(0.5))
        finally:
            server.close()
        self.assertEqual(server.received, vpn_backend.MANAGEMENT_STOP_COMMAND)

    def test_stop_via_socket_without_a_socket(self):
        backend = vpn_backend.VpnBackend(state_dir=self.tmp, runner=FakeRunner())
        out = []
        self.assertFalse(backend._stop_via_socket(0.1, status_timeout=0.1, status_out=out))
        self.assertEqual(out, [])

    def test_status_refreshes_the_open_sessions_bytes(self):
        backend = vpn_backend.VpnBackend(state_dir=self.tmp, runner=FakeRunner())
        backend.sessions.open(country="US", pid=4242)
        backend.pid_file.write_text("4242\n")
        with mock.patch.object(vpn_backend, "_pid_alive", return_value=True), mock.patch.object(
            vpn_backend, "_process_comm", return_value=FAKE_OPENVPN
        ), mock.patch.object(backend, "_management_query", return_value=STATUS_ANSWER), mock.patch.object(
            backend, "current_remote", return_value=""
        ):
            status = backend.status(check_egress=False)
        self.assertEqual((status["bytes_in"], status["bytes_out"]), (8192, 2048))
        current = backend.sessions.current()
        self.assertEqual((current["bytes_in"], current["bytes_out"]), (8192, 2048))


class TestScoringOutcome(unittest.TestCase):
    def test_fake_runner_without_recorder_records_nothing(self):
        backend = vpn_backend.VpnBackend(state_dir=tempfile.gettempdir(), runner=FakeRunner())
        with mock.patch.object(vpn_backend, "_scoring_outcome") as scoring:
            backend._record_outcome("vpngate", "1.1.1.1", success=True)
        scoring.assert_not_called()

    def test_recorder_errors_are_swallowed_and_blank_servers_skipped(self):
        calls = []

        def boom(*args, **kwargs):
            calls.append(args)
            raise RuntimeError("scoring down")

        backend = vpn_backend.VpnBackend(
            state_dir=tempfile.gettempdir(), runner=FakeRunner(), outcome_recorder=boom
        )
        backend._record_outcome("vpngate", "", success=True)
        self.assertEqual(calls, [])
        backend._record_outcome("vpngate", "1.1.1.1", success=False, reason="x")
        self.assertEqual(calls, [("vpngate", "1.1.1.1")])

    def test_scoring_outcome_degrades_on_a_narrow_signature(self):
        received = []

        def narrow(provider, server, *, success):
            received.append((provider, server, success))

        fake_module = SimpleNamespace(record_outcome=narrow)
        with mock.patch.dict("sys.modules", {"us_proxy.scoring": fake_module}):
            import us_proxy

            with mock.patch.object(us_proxy, "scoring", fake_module, create=True):
                vpn_backend._scoring_outcome("p", "s", success=True, connect_ms=5.0)
        self.assertEqual(received, [("p", "s", True)])


# ---------------------------------------------------------------------------
# vpn_ext commands
# ---------------------------------------------------------------------------


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class TestVpnHistoryCommand(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name
        log = session_log.SessionLog(self.dir)
        log.open(country="US", provider="vpngate", server="1.1.1.1", started_at=100.0)
        log.close("stopped", ended_at=160.0, bytes_in=2048, bytes_out=1024)
        log.open(country="SG", provider="vpngate", server="2.2.2.2", started_at=200.0)
        log.close("rotated", ended_at=230.0, bytes_in=1024, bytes_out=0)

    def test_json_lists_newest_first_with_totals(self):
        code, out, _ = run_cli(["vpn-history", "--state-dir", self.dir, "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual([s["country"] for s in payload["sessions"]], ["SG", "US"])
        summary = payload["summary"]
        self.assertEqual(summary["sessions"], 2)
        self.assertEqual(summary["duration_s"], 90.0)
        self.assertEqual((summary["bytes_in"], summary["bytes_out"]), (3072, 1024))

    def test_limit(self):
        code, out, _ = run_cli(["vpn-history", "--state-dir", self.dir, "--json", "--limit", "1"])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["sessions"]), 1)
        code, _, err = run_cli(["vpn-history", "--state-dir", self.dir, "--limit", "-1"])
        self.assertEqual(code, 1)
        self.assertIn("--limit", err)

    def test_text_table(self):
        code, out, _ = run_cli(["vpn-history", "--state-dir", self.dir])
        self.assertEqual(code, 0)
        self.assertIn("SG", out)
        self.assertIn("rotated", out)
        self.assertIn("2 session(s), 1m30s connected, RX 3.0 KB, TX 1.0 KB", out)

    def test_clear(self):
        code, out, _ = run_cli(["vpn-history", "--state-dir", self.dir, "--clear", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), {"ok": True, "cleared": 2})
        code, out, _ = run_cli(["vpn-history", "--state-dir", self.dir])
        self.assertIn("No VPN sessions", out)

    def test_formatters(self):
        self.assertEqual(vpn_ext.format_bytes(None), "0 B")
        self.assertEqual(vpn_ext.format_bytes(1536), "1.5 KB")
        self.assertEqual(vpn_ext.format_bytes(5 * 1024**4), "5120.0 GB")
        self.assertEqual(vpn_ext.format_duration(None), "-")
        self.assertEqual(vpn_ext.format_duration(59), "59s")
        self.assertEqual(vpn_ext.format_duration(3725), "1h02m")


class TestVpnFavoritesCommand(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name

    def fav(self, *argv):
        return run_cli(["vpn-favorites", "--state-dir", self.dir, *argv])

    def test_add_list_remove_round_trip(self):
        self.assertEqual(self.fav("add", "sg", "--provider", "vpngate")[0], 0)
        self.assertEqual(self.fav("add", "Japan")[0], 0)
        code, out, _ = self.fav("--json", "list")
        self.assertEqual(code, 0)
        rows = json.loads(out)["favorites"]
        self.assertEqual([(r["country"], r["provider"]) for r in rows], [("SG", "vpngate"), ("JP", "")])
        code, out, _ = self.fav()
        self.assertIn("1. SG via vpngate", out)
        self.assertIn("2. JP via auto", out)
        code, out, _ = self.fav("remove", "1", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["removed"][0]["country"], "SG")
        code, _, _ = self.fav("remove", "jp")
        self.assertEqual(code, 0)
        self.assertEqual(session_log.FavoritesStore(self.dir).list(), [])

    def test_auto_provider_is_stored_blank_and_json_flag_after_action(self):
        code, out, _ = self.fav("add", "US", "--provider", "auto", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["added"]["provider"], "")

    def test_invalid_input(self):
        code, _, err = self.fav("add", "XYZ")
        self.assertEqual(code, 1)
        self.assertIn("Unknown country", err)
        code, _, err = self.fav("add", "US", "--provider", "nope")
        self.assertEqual(code, 1)
        self.assertIn("Unknown VPN provider", err)
        code, out, _ = self.fav("remove", "4", "--json")
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["ok"])

    def test_empty_list(self):
        code, out, _ = self.fav()
        self.assertEqual(code, 0)
        self.assertIn("No favorites", out)


class FakeWatchBackend:
    """Stands in for VpnBackend in ``vpn-watch``: state and status are scripted."""

    instances = []

    def __init__(self, world, **kwargs):
        self.world = world
        self.kwargs = kwargs
        FakeWatchBackend.instances.append(self)

    def read_state(self):
        return dict(self.world["state"])

    def status(self, check_egress=True, timeout=0.0):
        self.world["status_calls"] += 1
        return {"running": self.world["running"], "pid": 4242 if self.world["running"] else None,
                "server": self.world["state"].get("server", ""), "provider": "vpngate",
                "bytes_in": 1, "bytes_out": 2}

    def rotate(self, index_next=0, count=8, **kwargs):
        self.world["rotations"].append((index_next, count, self.kwargs))
        outcome = self.world["rotate_results"].pop(0)
        if isinstance(outcome, Exception):
            self.world["state"].update({"running": False, "stop_reason": "rotated"})
            raise outcome
        self.world["running"] = bool(outcome.get("running"))
        self.world["state"].update({"running": self.world["running"], "server": outcome.get("server", "")})
        return outcome


class TestVpnWatchCommand(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.world = {
            "state": {"running": True, "target_country": "SG", "provider": "vpngate",
                      "requested_provider": "vpngate", "index": 0, "count": 4,
                      "server": "1.1.1.1"},
            "running": True,
            "rotations": [],
            "rotate_results": [],
            "status_calls": 0,
        }
        factory = lambda **kwargs: FakeWatchBackend(self.world, **kwargs)  # noqa: E731
        patcher = mock.patch.object(vpn_ext, "_backend_factory", factory)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.sleeps = []
        sleeper = mock.patch.object(vpn_ext, "_sleep", self.sleeps.append)
        sleeper.start()
        self.addCleanup(sleeper.stop)

    def watch(self, *argv):
        return run_cli(["vpn-watch", "--state-dir", self._tmp.name, *argv])

    def test_once_healthy(self):
        code, out, _ = self.watch("--once", "--json")
        self.assertEqual(code, 0)
        event = json.loads(out)
        self.assertEqual(event["state"], "up")
        self.assertTrue(event["changed"])
        self.assertEqual(self.world["rotations"], [])

    def test_once_after_user_stop_does_not_reconnect(self):
        self.world["running"] = False
        self.world["state"].update({"running": False, "stop_reason": "stopped"})
        code, out, _ = self.watch("--once", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["state"], "down")
        self.assertEqual(self.world["rotations"], [])

    def test_once_reconnects_an_unexpected_drop(self):
        self.world["running"] = False  # process gone, state still says running
        self.world["rotate_results"] = [{"running": True, "server": "2.2.2.2", "pid": 5151}]
        code, out, _ = self.watch("--once", "--json")
        self.assertEqual(code, 0)
        event = json.loads(out)
        self.assertEqual(event["action"], "reconnect")
        self.assertTrue(event["ok"])
        self.assertEqual(event["state"], "up")
        ((index_next, count, kwargs),) = self.world["rotations"]
        self.assertEqual(index_next, 4)
        self.assertEqual(kwargs["country"], "SG")
        self.assertEqual(kwargs["provider"], "vpngate")

    def test_once_reports_a_failed_reconnect(self):
        self.world["running"] = False
        self.world["rotate_results"] = [vpn_backend.VpnBackendError("no relays")]
        code, out, _ = self.watch("--once", "--json")
        self.assertEqual(code, 1)
        event = json.loads(out)
        self.assertFalse(event["ok"])
        self.assertEqual(event["failures"], 1)
        self.assertIn("no relays", event["error"])

    def test_no_reconnect_only_reports(self):
        self.world["running"] = False
        code, out, _ = self.watch("--once", "--no-reconnect")
        self.assertEqual(code, 1)
        self.assertIn("tunnel dropped", out)
        self.assertEqual(self.world["rotations"], [])

    def test_loop_gives_up_after_max_failures(self):
        self.world["running"] = False
        self.world["rotate_results"] = [
            vpn_backend.VpnBackendError("fail 1"),
            {"running": False, "error": "fail 2"},
        ]
        code, out, err = self.watch("--interval", "0.5", "--max-failures", "2")
        self.assertEqual(code, 1)
        self.assertIn("giving up after 2", err)
        self.assertEqual(len(self.world["rotations"]), 2)
        self.assertEqual(self.sleeps, [0.5])
        self.assertIn("reconnect failed", out)

    def test_loop_logs_transitions_and_stops_on_ctrl_c(self):
        ticks = {"n": 0}

        def sleep(_seconds):
            ticks["n"] += 1
            if ticks["n"] == 1:
                self.world["running"] = False  # drop between passes
                self.world["rotate_results"] = [{"running": True, "server": "3.3.3.3"}]
            elif ticks["n"] >= 3:
                raise KeyboardInterrupt

        with mock.patch.object(vpn_ext, "_sleep", sleep):
            code, out, _ = self.watch("--interval", "1", "--json")
        self.assertEqual(code, 0)
        events = [json.loads(line) for line in out.splitlines()]
        self.assertEqual([e["state"] for e in events], ["up", "up", "up"])
        self.assertEqual(events[1].get("action"), "reconnect")
        self.assertFalse(events[2]["changed"])

    def test_bad_arguments(self):
        self.assertEqual(self.watch("--interval", "0")[0], 1)
        self.assertEqual(self.watch("--max-failures", "0")[0], 1)

    def test_watch_once_helper_uses_a_real_backend_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            event = vpn_ext.watch_once(Path(tmp), backend_factory=vpn_backend.VpnBackend)
        self.assertEqual(event["state"], "down")
        self.assertEqual(self.world["status_calls"], 0)


class TestReconnectKeepsTheKillSwitch(unittest.TestCase):
    """A real ``VpnBackend`` through a reconnect with the kill switch armed.

    The canned ``FakeWatchBackend`` above never showed what ``rotate`` does to
    the ``pf`` anchor: it used to tear it down (and restore the ISP resolvers)
    BEFORE the replacement was dialed, so a failed reconnect left the host
    open while ``vpn.state`` had forgotten the kill switch.  Here the state is
    seeded as a protected tunnel whose OpenVPN died, every privileged batch is
    recorded, and the relay list is unavailable, as after a sleep/wake.
    """

    ARMED = {
        "running": True,
        "started": True,
        "pid": 999999,
        "target_country": "SG",
        "provider": "vpngate",
        "requested_provider": "vpngate",
        "index": 0,
        "count": 4,
        "server": "203.0.113.5",
        "servers": [{"ip": "203.0.113.5", "port": 443, "proto": "tcp"}],
        "firewall": True,
        "tunnel_if": "utun9",
        "dns": "1.1.1.1",
        "dns_previous": ["192.168.1.1"],
        "service": "Wi-Fi",
    }

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        (self.tmp / "openvpn.pid").write_text("999999\n")
        (self.tmp / "vpn.state").write_text(json.dumps(self.ARMED))
        self.runner = FakeRunner()

    def _state(self):
        return json.loads((self.tmp / "vpn.state").read_text())

    def _offline(self, **kwargs):
        # A fake binary path: CI runners have no OpenVPN, and the start must
        # reach list_servers() to fail for the reason this test is about.
        kwargs.setdefault("openvpn", FAKE_OPENVPN)
        backend = vpn_backend.VpnBackend(runner=self.runner, **kwargs)

        def no_relays(*_args, **_kwargs):
            raise vpn_backend.VpnBackendError("offline: no relays")

        backend.list_servers = no_relays
        return backend

    def test_watchdog_reconnect_that_fails_leaves_the_anchor_loaded(self):
        with mock.patch.object(vpn_backend, "_pid_alive", return_value=False):
            event = vpn_ext.Watchdog(self._offline, self.tmp, reconnect=True).check()
        state = self._state()

        self.assertEqual(event["state"], "dropped")
        self.assertEqual(event["action"], "reconnect")
        self.assertFalse(event["ok"])
        self.assertIn("no relays", event["error"])
        self.assertIs(event["killswitch_armed"], True)
        # No privileged batch removed the anchor or touched pf at all.
        flat = json.dumps(self.runner.calls)
        self.assertNotIn("pfctl -a com.usproxy -F rules", flat)
        self.assertNotIn("pfctl", flat)
        # The state still says armed, with the resolvers the ORIGINAL start
        # saved, and names the situation.
        self.assertFalse(state["running"])
        self.assertEqual(state["stop_reason"], "lost")
        self.assertIs(state["firewall"], True)
        self.assertEqual(state["tunnel_if"], "utun9")
        self.assertEqual(state["dns"], "1.1.1.1")
        self.assertEqual(state["dns_previous"], ["192.168.1.1"])
        self.assertEqual(state["service"], "Wi-Fi")
        self.assertEqual(state["warning"], vpn_backend.KILLSWITCH_ARMED_DOWN)
        # ``vpn status`` reports it the same way.
        status = vpn_backend.VpnBackend(state_dir=self.tmp, runner=self.runner).status(
            check_egress=False
        )
        self.assertFalse(status["running"])
        self.assertIs(status["firewall"], True)
        self.assertEqual(status["warning"], vpn_backend.KILLSWITCH_ARMED_DOWN)

    def test_switch_keeps_the_anchor_while_the_new_tunnel_is_dialed(self):
        backend = vpn_backend.VpnBackend(
            state_dir=self.tmp, runner=self.runner, openvpn=FAKE_OPENVPN, country="SG"
        )
        with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
            with mock.patch.object(vpn_backend, "_process_comm", return_value=FAKE_OPENVPN):
                with mock.patch.object(backend, "_wait_for_exit", return_value=True):
                    with mock.patch.object(
                        backend,
                        "_launch_and_verify",
                        side_effect=vpn_backend.VpnBackendError("relay refused"),
                    ):
                        with self.assertRaises(vpn_backend.VpnBackendError):
                            backend.start(
                                servers=[vpn_server("2.2.2.2")], switch=True, timeout=0.05
                            )
        state = self._state()

        # The old tunnel was stopped (one batch: launchd job + kill) but the
        # anchor was not removed and the state keeps every protection key.
        self.assertEqual(len(self.runner.calls), 1)
        flat = json.dumps(self.runner.calls)
        self.assertIn("-TERM 999999", flat)
        self.assertNotIn("-F rules", flat)
        self.assertFalse(state["running"])
        self.assertEqual(state["stop_reason"], "switched")
        self.assertIs(state["firewall"], True)
        self.assertEqual(state["dns_previous"], ["192.168.1.1"])

    def test_a_user_stop_still_removes_the_kept_anchor(self):
        with mock.patch.object(vpn_backend, "_pid_alive", return_value=False):
            vpn_ext.Watchdog(self._offline, self.tmp, reconnect=True).check()
            self.assertIs(self._state()["firewall"], True)
            backend = vpn_backend.VpnBackend(state_dir=self.tmp, runner=self.runner)
            self.assertFalse(backend.stop(timeout=0.0))
        state = self._state()
        self.assertIn("pfctl -a com.usproxy -F rules", json.dumps(self.runner.calls[-1]))
        for key in ("firewall", "dns", "dns_previous", "tunnel_if", "service", "warning"):
            self.assertNotIn(key, state)

    def test_no_killswitch_reconnect_still_tears_down(self):
        # ``--no-killswitch`` on the reconnect means the user wants it off.
        (self.tmp / "vpn.state").write_text(json.dumps(dict(self.ARMED, firewall=False)))
        with mock.patch.object(vpn_backend, "_pid_alive", return_value=False):
            event = vpn_ext.Watchdog(self._offline, self.tmp, reconnect=True).check()
        self.assertEqual(event["state"], "dropped")
        state = self._state()
        self.assertNotIn("firewall", state)
        self.assertNotIn("dns", state)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
