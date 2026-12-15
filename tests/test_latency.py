"""Offline unit tests for us_proxy.latency (loopback sockets only)."""

from __future__ import annotations

import base64
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from us_proxy import latency, vpn_providers, vpngate


def make_server(provider, ip, *, ping=0, port=1194, proto="udp", country="US", config=""):
    return vpn_providers.VpnServer(
        id=f"{provider}:{ip}",
        provider=provider,
        provider_name={"riseup": "RiseupVPN", "coopvpn": "CoopVPN"}.get(provider, "VPNGate"),
        hostname=f"{ip}.example.net",
        ip=ip,
        port=port,
        proto=proto,
        country_code=country,
        country_name="United States",
        ping_ms=ping,
        config_ovpn=config,
    )


def result(ip, port=1194, proto="udp", reachable=True, ms=None):
    return latency.ProbeResult(ip, port, proto, reachable, ms, time.time())


class FakeProber:
    """Scripted prober: ``{ip: latency_ms | False | None}``; records calls."""

    def __init__(self, table):
        self.table = table
        self.calls = []
        self.lock = threading.Lock()

    def __call__(self, ip, port, proto, *, timeout, source_ip, has_tls_key):
        with self.lock:
            self.calls.append((ip, port, proto, source_ip, has_tls_key))
        value = self.table.get(ip)
        if value is False:
            return result(ip, port, proto, False, None)
        if value is None:
            return result(ip, port, proto, None, None)
        return result(ip, port, proto, True, value)


class TestProbeServerLatency(unittest.TestCase):
    def test_tcp_loopback_measures_rtt_and_refused_port_is_unreachable(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        try:
            res = latency.probe_server_latency("127.0.0.1", port, "tcp", timeout=1.0, source_ip="127.0.0.1")
            self.assertTrue(res.reachable)
            self.assertGreaterEqual(res.latency_ms, 1)
            self.assertEqual((res.ip, res.port, res.proto), ("127.0.0.1", port, "tcp"))
        finally:
            listener.close()
        refused = latency.probe_server_latency("127.0.0.1", port, "tcp-client", timeout=0.5)
        self.assertFalse(refused.reachable)
        self.assertIsNone(refused.latency_ms)
        # A bad source address is ignored rather than failing the probe.
        bad_src = latency.probe_server_latency("127.0.0.1", port, "tcp", timeout=0.5, source_ip="203.0.113.250")
        self.assertFalse(bad_src.reachable)

    def test_udp_loopback_reply_timeout_and_tls_key_skip(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(2.0)
        port = server.getsockname()[1]
        received = []

        def echo():
            try:
                data, addr = server.recvfrom(2048)
                received.append(data)
                server.sendto(b"\x40reply", addr)
            except OSError:
                pass

        thread = threading.Thread(target=echo, daemon=True)
        thread.start()
        try:
            res = latency.probe_server_latency("127.0.0.1", port, "udp", timeout=1.0)
            thread.join(2)
            self.assertTrue(res.reachable)
            self.assertGreaterEqual(res.latency_ms, 1)
            self.assertEqual(len(received), 1)
            self.assertEqual(len(received[0]), 14)
            self.assertEqual(received[0][:1], b"\x38")
            self.assertEqual(received[0][9:], b"\x00" * 5)

            silent = latency.probe_server_latency("127.0.0.1", port, "udp", timeout=0.2)
            self.assertFalse(silent.reachable)
            self.assertIsNone(silent.latency_ms)

            with mock.patch.object(latency.socket, "socket") as sock_cls:
                skipped = latency.probe_server_latency("127.0.0.1", port, "udp", has_tls_key=True)
            sock_cls.assert_not_called()
            self.assertIsNone(skipped.reachable)
            self.assertIsNone(skipped.latency_ms)
        finally:
            server.close()


class TestLatencyCache(unittest.TestCase):
    def test_hit_expiry_clear_and_snapshot(self):
        cache = latency.LatencyCache()
        cache.put(result("1.1.1.1", 443, "TCP", True, 20))
        hit = cache.get("1.1.1.1", "443", "tcp")
        self.assertEqual(hit.latency_ms, 20)
        self.assertIn(("1.1.1.1", 443, "tcp"), cache.snapshot())

        stale = latency.ProbeResult("2.2.2.2", 1194, "udp", True, 9, time.time() - 500)
        cache.put(stale)
        self.assertNotIn(("2.2.2.2", 1194, "udp"), cache.snapshot(ttl=90))
        self.assertIn(("2.2.2.2", 1194, "udp"), cache.snapshot(ttl=1000))
        self.assertIsNone(cache.get("2.2.2.2", 1194, "udp", ttl=90))
        self.assertIsNone(cache.get("2.2.2.2", 1194, "udp", ttl=1000))  # evicted by the miss

        cache.clear()
        self.assertEqual(cache.snapshot(), {})
        self.assertIsNone(cache.get("1.1.1.1", 443, "tcp"))


class TestServerIntrospection(unittest.TestCase):
    def test_probe_key_and_tls_key_without_lazy_fetches(self):
        resolver = mock.Mock(return_value="should-not-run")
        srv = make_server("riseup", "51.15.1.1", port=443, proto="tcp")
        srv._config_resolver = resolver
        self.assertEqual(latency.server_probe_key(srv), ("51.15.1.1", 443, "tcp"))
        self.assertFalse(latency.server_has_tls_key(srv))
        resolver.assert_not_called()

        keyed = make_server("vpngate", "1.2.3.4", config="client\n<tls-crypt>\nX\n</tls-crypt>\n")
        self.assertTrue(latency.server_has_tls_key(keyed))

        cfg = "client\nproto tcp\nremote 203.0.113.7 995\n<tls-auth>\nK\n</tls-auth>\n"
        vg = vpngate.VpnGateServer(
            hostname="vpn1", ip="203.0.113.7", ping=12,
            config_base64=base64.b64encode(cfg.encode()).decode(),
        )
        self.assertEqual(latency.server_probe_key(vg), ("203.0.113.7", 995, "tcp"))
        self.assertTrue(latency.server_has_tls_key(vg))
        self.assertEqual(latency.effective_latency(vg, None), (1, 12))


class TestProbeServers(unittest.TestCase):
    def test_samples_per_provider_prefers_healthy_and_uses_cache(self):
        servers = [make_server("vpngate", f"203.0.113.{i}") for i in range(1, 7)]
        servers += [make_server("riseup", "198.51.100.1"), make_server("riseup", "198.51.100.1")]
        prober = FakeProber({})
        cache = latency.LatencyCache()
        res = latency.probe_servers(
            servers, max_per_provider=2, bad_servers={"203.0.113.1"}, cache=cache,
            source_ip="172.20.0.2", prober=prober,
        )
        probed = sorted(c[0] for c in prober.calls)
        self.assertEqual(probed, ["198.51.100.1", "203.0.113.2", "203.0.113.3"])
        self.assertEqual(len(res), 3)
        self.assertTrue(all(c[3] == "172.20.0.2" for c in prober.calls))
        self.assertEqual(len(cache.snapshot()), 3)

        prober.calls.clear()
        again = latency.probe_servers(servers, max_per_provider=2, bad_servers={"203.0.113.1"}, cache=cache, prober=prober)
        self.assertEqual(prober.calls, [])
        self.assertEqual(set(again), set(res))

        latency.probe_servers(servers, max_per_provider=2, bad_servers={"203.0.113.1"}, cache=cache, force=True, prober=prober)
        self.assertEqual(len(prober.calls), 3)

    def test_simple_prober_signature_and_crash_are_tolerated(self):
        servers = [make_server("coopvpn", "192.0.2.1"), make_server("coopvpn", "192.0.2.2")]

        def simple(ip, port, proto):
            if ip.endswith(".2"):
                raise RuntimeError("boom")
            return 33

        res = latency.probe_servers(servers, prober=simple)
        self.assertEqual(res[("192.0.2.1", 1194, "udp")].latency_ms, 33)
        self.assertIsNone(res[("192.0.2.2", 1194, "udp")].reachable)


class TestRanking(unittest.TestCase):
    def setUp(self):
        self.rise = make_server("riseup", "198.51.100.1")
        self.coop = make_server("coopvpn", "192.0.2.1")
        self.vg = make_server("vpngate", "203.0.113.1", ping=80)
        self.vg_dead = make_server("vpngate", "203.0.113.2")
        self.probes = {
            latency.server_probe_key(self.rise): result("198.51.100.1", ms=35),
            latency.server_probe_key(self.coop): result("192.0.2.1", ms=50),
            latency.server_probe_key(self.vg): result("203.0.113.1", ms=15),
            latency.server_probe_key(self.vg_dead): result("203.0.113.2", reachable=False),
        }

    def test_lowest_measured_latency_wins_across_providers(self):
        servers = [self.vg_dead, self.coop, self.rise, self.vg]
        ranked = latency.rank_servers_by_latency(servers, probes=self.probes)
        self.assertEqual(ranked, [self.vg, self.rise, self.coop, self.vg_dead])
        with_bad = latency.rank_servers_by_latency(servers, probes=self.probes, bad_servers={"203.0.113.1"})
        self.assertEqual(with_bad, [self.rise, self.coop, self.vg_dead, self.vg])

    def test_reported_and_unknown_tiers(self):
        unknown = make_server("riseup", "198.51.100.9")
        ranked = latency.rank_servers_by_latency([unknown, self.vg])
        self.assertEqual(ranked, [self.vg, unknown])  # reported 80 ms beats unknown
        legacy = latency.rank_servers_by_latency([self.vg, unknown], use_reported_ping=False)
        self.assertEqual(legacy, [unknown, self.vg])  # cert-only preference when unprobed

    def test_rotation_deprioritization(self):
        servers = [self.vg, self.rise, self.coop]
        nxt = latency.rank_servers_by_latency(servers, probes=self.probes, deprioritize_providers={"vpngate"})
        self.assertEqual(nxt[0], self.rise)
        nxt = latency.rank_servers_by_latency(servers, probes=self.probes, deprioritize_providers={"vpngate", "riseup"})
        self.assertEqual(nxt[0], self.coop)
        # A pinned provider ignores provider history but honors relay history.
        pinned = latency.rank_servers_by_latency(
            servers, probes=self.probes, provider_explicit=True,
            deprioritize_providers={"vpngate"}, deprioritize_relays={"203.0.113.1"},
        )
        self.assertEqual(pinned, [self.rise, self.coop, self.vg])

    def test_unprobed_tie_break_matches_legacy_order(self):
        vg1 = make_server("vpngate", "203.0.113.1")
        vg2 = make_server("vpngate-mirror", "203.0.113.2")
        coop = make_server("coopvpn", "192.0.2.9")
        rise_bad = make_server("riseup", "198.51.100.1")
        rise_ok = make_server("riseup", "198.51.100.2")
        servers = [vg1, vg2, coop, rise_bad, rise_ok]
        self.assertEqual(
            latency.rank_servers_by_latency(servers, bad_servers={"198.51.100.1"}),
            [rise_ok, coop, vg1, vg2, rise_bad],
        )
        self.assertEqual(
            latency.rank_servers_by_latency(servers, bad_servers={"203.0.113.1"}, provider_explicit=True),
            [vg2, coop, rise_bad, rise_ok, vg1],
        )

    def test_provider_batches_and_rotation_wraparound(self):
        a = [make_server("vpngate", f"203.0.113.{i}") for i in range(6)]
        b = [make_server("riseup", "198.51.100.1")]
        batches = latency.build_provider_batches(a[:1] + b + a[1:], max_attempts=4, stride=2)
        self.assertEqual([x[0].ip for x in batches], ["203.0.113.0", "198.51.100.1", "203.0.113.2", "203.0.113.4"])

        servers = [a[0], b[0]]
        provs, relays = latency.rotation_exclusions(
            servers, visited_providers=["vpngate", "riseup"], visited_relays=["203.0.113.0", "198.51.100.1"]
        )
        self.assertEqual((provs, relays), ([], ["198.51.100.1"]))
        provs, relays = latency.rotation_exclusions(servers, visited_providers=["vpngate"], visited_relays=["203.0.113.0"])
        self.assertEqual((provs, relays), (["vpngate"], ["203.0.113.0"]))
        provs, relays = latency.rotation_exclusions([a[0]], visited_providers=["vpngate"], visited_relays=["203.0.113.0"])
        self.assertEqual((provs, relays), ([], []))


class TestSummaries(unittest.TestCase):
    def test_summarize_sorts_providers_by_latency(self):
        rise = [make_server("riseup", "198.51.100.1"), make_server("riseup", "198.51.100.2")]
        coop = [make_server("coopvpn", "192.0.2.1")]
        vg = [make_server("vpngate", f"203.0.113.{i}", ping=90) for i in range(3)]
        dead = [make_server("vpngate-mirror", "203.0.113.99")]
        probes = {
            latency.server_probe_key(rise[1]): result("198.51.100.2", ms=31),
            latency.server_probe_key(rise[0]): result("198.51.100.1", reachable=False),
            latency.server_probe_key(coop[0]): result("192.0.2.1", ms=22),
            latency.server_probe_key(dead[0]): result("203.0.113.99", reachable=False),
        }
        rows = latency.summarize_country_providers(rise + coop + vg + dead, probes=probes)
        self.assertEqual([r["id"] for r in rows], ["coopvpn", "riseup", "vpngate", "vpngate-mirror"])
        self.assertEqual(rows[0], {
            "id": "coopvpn", "name": "CoopVPN", "servers": 1, "cities": [], "best_ping_ms": 22,
            "measured_ping_ms": 22, "reachable": True, "best_speed_mbps": None,
        })
        self.assertEqual((rows[1]["servers"], rows[1]["best_ping_ms"], rows[1]["reachable"]), (2, 31, True))
        self.assertEqual((rows[2]["best_ping_ms"], rows[2]["measured_ping_ms"], rows[2]["reachable"]), (90, None, None))
        self.assertEqual((rows[3]["best_ping_ms"], rows[3]["reachable"]), (None, False))

        enriched = latency.enrich_server_dict(coop[0], probes)
        self.assertEqual((enriched["ping_ms"], enriched["measured_ping_ms"], enriched["reachable"]), (22, 22, True))
        plain = latency.enrich_server_dict(vg[0], probes)
        self.assertEqual((plain["ping_ms"], plain["measured_ping_ms"], plain["reachable"]), (90, None, None))

    def test_list_all_countries_reports_provider_details(self):
        rise = make_server("riseup", "198.51.100.1", country="NL")
        coop = make_server("coopvpn", "192.0.2.1", country="NL")
        vg = make_server("vpngate", "203.0.113.1", ping=40, country="NL")
        probes = {
            latency.server_probe_key(rise): result("198.51.100.1", ms=18),
            latency.server_probe_key(coop): result("192.0.2.1", ms=27),
        }
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([vg, coop, rise], {})):
            rows, _ = vpn_providers.list_all_countries(probes=probes)
            unprobed, _ = vpn_providers.list_all_countries(probes={})
        nl = rows[0]
        self.assertEqual(nl["providers"], ["riseup", "coopvpn", "vpngate"])
        self.assertEqual(nl["best_provider"], "riseup")
        self.assertEqual(nl["best_ping_ms"], 18)
        self.assertTrue(nl["latency_measured"])
        self.assertEqual(nl["provider_details"][1]["measured_ping_ms"], 27)
        self.assertEqual(unprobed[0]["best_ping_ms"], 40)
        self.assertFalse(unprobed[0]["latency_measured"])
        self.assertEqual(unprobed[0]["best_provider"], "vpngate")


class SlowProber:
    """``{ip: (delay_s, latency_ms | False)}``; sleeps ``delay_s`` before answering."""

    def __init__(self, table):
        self.table = table

    def __call__(self, ip, port, proto, *, timeout, source_ip, has_tls_key):
        delay, value = self.table[ip]
        time.sleep(delay)
        if value is False:
            return result(ip, port, proto, False, None)
        return result(ip, port, proto, True, value)


class TestProbeEarlyExit(unittest.TestCase):
    def setUp(self):
        self.servers = [
            make_server("riseup", "10.0.0.1"),
            make_server("coopvpn", "10.0.0.2"),
            make_server("vpngate", "10.0.0.3"),
        ]
        self.prober = SlowProber({
            "10.0.0.1": (0.0, 30),
            "10.0.0.2": (0.0, 40),
            "10.0.0.3": (1.5, False),  # a dead relay that hangs to its timeout
        })

    def test_max_wait_returns_without_the_hung_relay(self):
        cache = latency.LatencyCache()
        started = time.monotonic()
        res = latency.probe_servers(self.servers, prober=self.prober, cache=cache, max_wait=0.3)
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(sorted(k[0] for k in res), ["10.0.0.1", "10.0.0.2"])
        # Unfinished probes are not cached as dead.
        self.assertIsNone(cache.get("10.0.0.3", 1194, "udp"))

    def test_min_reachable_returns_once_enough_relays_answer(self):
        started = time.monotonic()
        res = latency.probe_servers(self.servers, prober=self.prober, min_reachable=2)
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual({k[0] for k, v in res.items() if v.reachable}, {"10.0.0.1", "10.0.0.2"})

    def test_min_reachable_counts_cached_hits(self):
        cache = latency.LatencyCache()
        cache.put(result("10.0.0.1", ms=30))
        cache.put(result("10.0.0.2", ms=40))
        prober = mock.Mock(side_effect=AssertionError("probe started"))
        res = latency.probe_servers(
            self.servers[:2] + [make_server("vpngate", "10.0.0.3")],
            cache=cache, prober=prober, min_reachable=2,
        )
        self.assertEqual(sorted(k[0] for k in res), ["10.0.0.1", "10.0.0.2"])
        prober.assert_not_called()

    def test_cancel_event_aborts_promptly(self):
        cancel = threading.Event()
        threading.Timer(0.1, cancel.set).start()
        prober = SlowProber({ip: (1.5, 20) for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3")})
        started = time.monotonic()
        res = latency.probe_servers(self.servers, prober=prober, cancel_event=cancel)
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(res, {})

    def test_already_cancelled_probes_nothing(self):
        cancel = threading.Event()
        cancel.set()
        prober = mock.Mock(side_effect=AssertionError("probe started"))
        self.assertEqual(latency.probe_servers(self.servers, prober=prober, cancel_event=cancel), {})

    def test_without_limits_every_relay_is_reported(self):
        prober = SlowProber({"10.0.0.1": (0.0, 30), "10.0.0.2": (0.0, 40), "10.0.0.3": (0.05, False)})
        res = latency.probe_servers(self.servers, prober=prober, max_wait=5.0)
        self.assertEqual(len(res), 3)
        self.assertFalse(res[("10.0.0.3", 1194, "udp")].reachable)


class TestLatencyDiskCache(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "sub" / "latency_cache.json"

    def test_round_trip_keeps_fresh_entries_only(self):
        cache = latency.LatencyCache()
        cache.put(result("1.1.1.1", 443, "tcp", True, 20))
        cache.put(result("2.2.2.2", 1194, "udp", False, None))
        cache.put(latency.ProbeResult("3.3.3.3", 1194, "udp", True, 9, time.time() - 500))
        self.assertTrue(latency.save_disk_cache(cache, self.path))
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

        fresh = latency.LatencyCache()
        self.assertEqual(latency.load_disk_cache(fresh, self.path), 2)
        self.assertEqual(fresh.get("1.1.1.1", 443, "tcp").latency_ms, 20)
        self.assertFalse(fresh.get("2.2.2.2", 1194, "udp").reachable)
        self.assertIsNone(fresh.get("3.3.3.3", 1194, "udp"))

    def test_save_merges_other_processes_entries_newest_wins(self):
        older = latency.LatencyCache()
        older.put(latency.ProbeResult("1.1.1.1", 443, "tcp", True, 80, time.time() - 30))
        older.put(result("4.4.4.4", 443, "tcp", True, 15))
        latency.save_disk_cache(older, self.path)

        newer = latency.LatencyCache()
        newer.put(result("1.1.1.1", 443, "tcp", True, 25))
        latency.save_disk_cache(newer, self.path)

        merged = latency.LatencyCache()
        merged.load(self.path)
        self.assertEqual(merged.get("1.1.1.1", 443, "tcp").latency_ms, 25)
        self.assertEqual(merged.get("4.4.4.4", 443, "tcp").latency_ms, 15)

    def test_load_never_overwrites_a_newer_in_memory_result(self):
        disk = latency.LatencyCache()
        disk.put(latency.ProbeResult("1.1.1.1", 443, "tcp", True, 80, time.time() - 30))
        latency.save_disk_cache(disk, self.path)
        live = latency.LatencyCache()
        live.put(result("1.1.1.1", 443, "tcp", True, 25))
        self.assertEqual(live.load(self.path), 0)
        self.assertEqual(live.get("1.1.1.1", 443, "tcp").latency_ms, 25)

    def test_bad_files_and_entries_are_ignored(self):
        cache = latency.LatencyCache()
        self.assertEqual(latency.load_disk_cache(cache, self.path), 0)  # missing
        self.path.parent.mkdir(parents=True)
        for text in ("not json", "[]", '{"entries": 5}'):
            self.path.write_text(text)
            self.assertEqual(latency.load_disk_cache(cache, self.path), 0)
        now = time.time()
        rows = [
            {"ip": "", "port": 1, "proto": "tcp", "reachable": True, "latency_ms": 5, "measured_at": now},
            {"ip": "1.1.1.1", "port": "x", "proto": "tcp", "reachable": True, "latency_ms": 5, "measured_at": now},
            {"ip": "1.1.1.1", "port": 1, "proto": "tcp", "reachable": "yes", "latency_ms": 5, "measured_at": now},
            {"ip": "1.1.1.1", "port": 1, "proto": "tcp", "reachable": True, "latency_ms": None, "measured_at": now},
            {"ip": "1.1.1.1", "port": 1, "proto": "tcp", "reachable": True, "latency_ms": 5, "measured_at": now + 3600},
            {"ip": "5.5.5.5", "port": 443, "proto": "TCP", "reachable": True, "latency_ms": 7, "measured_at": now},
        ]
        self.path.write_text(json.dumps({"entries": rows}))
        self.assertEqual(latency.load_disk_cache(cache, self.path), 1)
        self.assertEqual(cache.get("5.5.5.5", 443, "tcp").latency_ms, 7)

    def test_unwritable_target_is_swallowed(self):
        blocker = Path(self._tmp.name) / "file"
        blocker.write_text("x")
        cache = latency.LatencyCache()
        cache.put(result("1.1.1.1", 443, "tcp", True, 20))
        self.assertFalse(latency.save_disk_cache(cache, blocker / "latency_cache.json"))

    def test_path_resolution_and_no_implicit_disk_access(self):
        with mock.patch.dict(os.environ, {latency.LATENCY_CACHE_ENV: str(self.path)}):
            self.assertEqual(latency.disk_cache_path(), self.path)
        with mock.patch.dict(os.environ, {latency.LATENCY_CACHE_ENV: ""}):
            self.assertEqual(latency.disk_cache_path(), latency.DEFAULT_DISK_CACHE_PATH)
        # probe_servers and LatencyCache never touch the disk on their own.
        with mock.patch.object(latency, "_read_disk_entries", side_effect=AssertionError("read")), \
                mock.patch.object(latency, "_write_atomic", side_effect=AssertionError("write")):
            cache = latency.LatencyCache()
            latency.probe_servers([make_server("riseup", "10.0.0.1")], cache=cache,
                                  prober=FakeProber({"10.0.0.1": 5}))
            self.assertEqual(len(cache), 1)


if __name__ == "__main__":
    unittest.main()
