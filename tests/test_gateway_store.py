"""Offline unit tests for us_proxy.gateway_store (history, usage, schedule, favorites)."""

from __future__ import annotations

import datetime as dt
import json
import os
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path

from us_proxy import gateway_store, geo


def _norm_provider(value):
    if value is None or not isinstance(value, str) or value.strip().lower() in ("", "auto", "all"):
        return None
    return value.strip().lower()


class Clock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class TestAtomicJson(unittest.TestCase):
    def test_write_is_private_and_leaves_no_temp_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "doc.json"
            gateway_store.write_json_atomic(path, {"a": 1})
            self.assertEqual(json.loads(path.read_text()), {"a": 1})
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(os.listdir(path.parent), ["doc.json"])
            path.write_text("{not json")
            self.assertEqual(gateway_store.read_json(path, {"d": 1}), {"d": 1})

    def test_concurrent_writers_never_corrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = gateway_store.UsageStore(Path(tmp) / "usage.json")
            threads = [threading.Thread(target=lambda: [store.add(10, 1) for _ in range(25)]) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(store.summary()["today"], {"rx": 2000, "tx": 200})
            reloaded = gateway_store.UsageStore(Path(tmp) / "usage.json")
            self.assertEqual(reloaded.summary()["today"], {"rx": 2000, "tx": 200})


class TestHistoryStore(unittest.TestCase):
    def test_session_lifecycle_totals_and_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(1_000_000.0)
            path = Path(tmp) / "history.json"
            hist = gateway_store.HistoryStore(path, max_sessions=3, clock=clock)
            for i in range(5):
                hist.start(country="US", provider="riseup", server=f"10.0.0.{i}")
                hist.add_bytes(100, 10)
                clock.now += 60
                rec = hist.end("rotate")
                self.assertEqual(rec["duration_s"], 60)
            hist.start(country="DE", provider="coopvpn", server="1.2.3.4")
            clock.now += 5
            snap = hist.snapshot(limit=10)
            self.assertEqual(len(snap["sessions"]), 4)  # 3 kept + live one
            live = snap["sessions"][0]
            self.assertIsNone(live["ended_at"])
            self.assertIsNone(live["end_reason"])
            self.assertEqual(live["duration_s"], 5)
            self.assertEqual([s["server"] for s in snap["sessions"][1:]], ["10.0.0.4", "10.0.0.3", "10.0.0.2"])
            self.assertEqual(
                snap["totals"], {"sessions": 4, "duration_s": 185, "rx_bytes": 300, "tx_bytes": 30}
            )
            self.assertEqual(
                sorted(snap["sessions"][1]),
                sorted(["id", "country", "provider", "server", "city", "region", "location",
                        "started_at", "ended_at", "duration_s", "rx_bytes", "tx_bytes", "end_reason"]),
            )
            self.assertEqual(len(hist.snapshot(limit=1)["sessions"]), 1)

            # A restarted gateway closes the open session where it was last seen.
            hist.add_bytes(7, 3)
            clock.now += 1000
            again = gateway_store.HistoryStore(path, max_sessions=3, clock=clock)
            self.assertIsNone(again.active)
            newest = again.snapshot()["sessions"][0]
            self.assertEqual(newest["end_reason"], "restart")
            self.assertEqual(newest["duration_s"], 5)
            self.assertEqual(newest["rx_bytes"], 7)

            again.clear()
            self.assertEqual(again.snapshot()["sessions"], [])

    def test_start_while_open_closes_previous_as_switch(self):
        with tempfile.TemporaryDirectory() as tmp:
            hist = gateway_store.HistoryStore(Path(tmp) / "h.json")
            hist.start(country="US", provider="a", server="1")
            hist.start(country="FR", provider="b", server="2")
            sessions = hist.snapshot()["sessions"]
            self.assertEqual(sessions[1]["end_reason"], "switch")
            self.assertEqual(hist.end("disconnect")["country"], "FR")
            self.assertIsNone(hist.end("disconnect"))


class TestUsageStore(unittest.TestCase):
    def test_today_month_and_by_day(self):
        with tempfile.TemporaryDirectory() as tmp:
            day = dt.datetime(2026, 12, 3, 12, 0)
            clock = Clock(day.timestamp())
            usage = gateway_store.UsageStore(Path(tmp) / "u.json", clock=clock)
            usage.add(500, 50)
            clock.now -= 5 * 86400  # Nov 28: previous month
            usage.add(1000, 100)
            clock.now = day.timestamp() + 86400  # Dec 4
            usage.add(1, 2)
            usage.add(0, 0)
            summary = usage.summary(days=30)
            self.assertEqual(summary["today"], {"rx": 1, "tx": 2})
            self.assertEqual(summary["month"], {"rx": 501, "tx": 52})
            self.assertEqual(len(summary["by_day"]), 30)
            self.assertEqual(summary["by_day"][-1], {"date": "2026-12-04", "rx": 1, "tx": 2})
            by_date = {d["date"]: d for d in summary["by_day"]}
            self.assertEqual(by_date["2026-11-28"]["rx"], 1000)

    def test_old_days_are_pruned(self):
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(time.time() - (gateway_store.USAGE_KEEP_DAYS + 5) * 86400)
            path = Path(tmp) / "u.json"
            usage = gateway_store.UsageStore(path, clock=clock)
            usage.add(1, 1)
            clock.now = time.time()
            usage.add(2, 2)
            self.assertEqual(len(json.loads(path.read_text())["days"]), 1)


class TestScheduleStore(unittest.TestCase):
    def _store(self, tmp):
        return gateway_store.ScheduleStore(
            Path(tmp) / "s.json", normalize_country=geo.normalize_country, normalize_provider=_norm_provider
        )

    def test_defaults_partial_updates_and_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(tmp)
            self.assertEqual(
                store.get(),
                {
                    "auto_rotate_minutes": 0,
                    "auto_connect": {"enabled": False, "country": "US", "provider": None},
                    "quiet_hours": {"enabled": False, "start": "23:00", "end": "07:00"},
                    "auto_connect_on_client": True,
                },
            )
            store.update({"auto_rotate_minutes": "30"})
            out = store.update({"auto_connect": {"enabled": True, "country": "germany", "provider": "Riseup"}})
            self.assertEqual(out["auto_rotate_minutes"], 30)
            self.assertEqual(out["auto_connect"], {"enabled": True, "country": "DE", "provider": "riseup"})
            out = store.update({"quiet_hours": {"enabled": "on", "start": "1:05"}})
            self.assertEqual(out["quiet_hours"], {"enabled": True, "start": "01:05", "end": "07:00"})
            self.assertEqual(self._store(tmp).get(), out)

    def test_invalid_values_raise_and_change_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(tmp)
            for bad in (
                {"auto_rotate_minutes": -1},
                {"auto_rotate_minutes": "soon"},
                {"quiet_hours": {"start": "25:00"}},
                {"quiet_hours": {"enabled": "maybe"}},
                {"auto_connect": {"country": "Atlantis"}},
                {"auto_connect": "yes"},
            ):
                with self.assertRaises(ValueError, msg=bad):
                    store.update(bad)
            self.assertEqual(store.get()["auto_rotate_minutes"], 0)
            self.assertFalse((Path(tmp) / "s.json").exists())

    def test_quiet_hours_window_wraps_midnight(self):
        def at(hh, mm):
            return dt.datetime(2026, 12, 12, hh, mm).timestamp()

        overnight = {"enabled": True, "start": "23:00", "end": "07:00"}
        self.assertTrue(gateway_store.in_quiet_hours(overnight, at(23, 30)))
        self.assertTrue(gateway_store.in_quiet_hours(overnight, at(6, 59)))
        self.assertFalse(gateway_store.in_quiet_hours(overnight, at(7, 0)))
        daytime = {"enabled": True, "start": "09:00", "end": "17:00"}
        self.assertTrue(gateway_store.in_quiet_hours(daytime, at(12, 0)))
        self.assertFalse(gateway_store.in_quiet_hours(daytime, at(18, 0)))
        self.assertFalse(gateway_store.in_quiet_hours({**daytime, "enabled": False}, at(12, 0)))
        self.assertFalse(gateway_store.in_quiet_hours({"enabled": True, "start": "08:00", "end": "08:00"}, at(8, 0)))


class TestFavoritesStore(unittest.TestCase):
    def test_add_update_remove_and_persist(self):
        with tempfile.TemporaryDirectory() as tmp:
            def make():
                return gateway_store.FavoritesStore(
                    Path(tmp) / "f.json",
                    normalize_country=geo.normalize_country,
                    normalize_provider=_norm_provider,
                    default_label=lambda c, p: f"{c}/{p or 'auto'}",
                )

            favs = make()
            favs.add(country="us")
            favs.add(country="DE", provider="riseup", label="  Berlin   fast ")
            items = favs.add(country="us", provider="auto", label="Home")
            self.assertEqual(
                items,
                [
                    {"country": "US", "provider": None, "label": "Home"},
                    {"country": "DE", "provider": "riseup", "label": "Berlin fast"},
                ],
            )
            self.assertEqual(make().list(), items)
            self.assertEqual(make().remove(country="US"), [items[1]])
            with self.assertRaises(ValueError):
                favs.add(country="")


if __name__ == "__main__":
    unittest.main()
