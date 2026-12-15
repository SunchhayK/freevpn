"""Offline tests for provider_cache, scoring, reputation CLI and web routes."""

from __future__ import annotations

import contextlib
import email.message
import http.client
import io
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

from us_proxy import latency, provider_cache, scoring, vpn_providers
from us_proxy.commands import reputation_cmd
from us_proxy.web_routes import load_routes, reputation_ext

NOW = 1_800_000_000.0


def _server(ip: str, provider: str = "vpngate", port: int = 1194, proto: str = "udp", ping: int = 0):
    return vpn_providers.VpnServer(
        id=f"{provider}:{ip}:{port}:{proto}",
        provider=provider,
        provider_name=provider,
        hostname="",
        ip=ip,
        port=port,
        proto=proto,
        country_code="US",
        ping_ms=ping,
    )


def _probe(ip: str, ms: int, port: int = 1194, proto: str = "udp") -> latency.ProbeResult:
    return latency.ProbeResult(ip=ip, port=port, proto=proto, reachable=True, latency_ms=ms, measured_at=NOW)


class _TmpDirCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)


# ---------------------------------------------------------------------------
# http_conditional_fetch
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, body: str, headers: Dict[str, str], status: int = 200) -> None:
        self._body = body.encode("utf-8")
        self.headers = headers
        self.status = status

    def read(self, size: int = -1) -> bytes:
        return self._body if size is None or size < 0 else self._body[:size]

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: Any) -> None:
        return None


def _http_error(code: int, headers: Dict[str, str] | None = None) -> urllib.error.HTTPError:
    msg = email.message.Message()
    for k, v in (headers or {}).items():
        msg[k] = v
    return urllib.error.HTTPError("https://x.test/list", code, "err", msg, None)


class HttpConditionalFetchTests(unittest.TestCase):
    def test_200_returns_body_and_validators(self) -> None:
        resp = _FakeResponse("hello", {"ETag": '"v1"', "Last-Modified": "Mon, 01 Jan 2024 00:00:00 GMT"})
        with mock.patch("urllib.request.urlopen", return_value=resp) as urlopen:
            result = provider_cache.http_conditional_fetch("https://x.test/list", 3.0)
        self.assertEqual(result.status, 200)
        self.assertEqual(result.text, "hello")
        self.assertEqual(result.etag, '"v1"')
        self.assertEqual(result.last_modified, "Mon, 01 Jan 2024 00:00:00 GMT")
        request = urlopen.call_args[0][0]
        self.assertIsNone(request.get_header("If-none-match"))
        self.assertEqual(urlopen.call_args[1]["timeout"], 3.0)

    def test_sends_validators_and_maps_304(self) -> None:
        captured: List[Any] = []

        def fake(request: Any, timeout: float) -> Any:
            captured.append(request)
            raise _http_error(304, {"ETag": '"v2"'})

        with mock.patch("urllib.request.urlopen", side_effect=fake):
            result = provider_cache.http_conditional_fetch(
                "https://x.test/list", 1.0, etag='"v1"', last_modified="Mon, 01 Jan 2024 00:00:00 GMT"
            )
        self.assertEqual(result.status, 304)
        self.assertEqual(result.text, "")
        self.assertEqual(result.etag, '"v2"')
        self.assertEqual(result.last_modified, "Mon, 01 Jan 2024 00:00:00 GMT")
        self.assertEqual(captured[0].get_header("If-none-match"), '"v1"')
        self.assertEqual(captured[0].get_header("If-modified-since"), "Mon, 01 Jan 2024 00:00:00 GMT")

    def test_error_classification(self) -> None:
        cases = [
            (_http_error(503), provider_cache.TransientFetchError),
            (_http_error(429), provider_cache.TransientFetchError),
            (urllib.error.URLError("dns"), provider_cache.TransientFetchError),
            (TimeoutError("slow"), provider_cache.TransientFetchError),
            (http.client.IncompleteRead(b"x"), provider_cache.TransientFetchError),
        ]
        for exc, expected in cases:
            with self.subTest(exc=exc), mock.patch("urllib.request.urlopen", side_effect=exc):
                with self.assertRaises(expected):
                    provider_cache.http_conditional_fetch("https://x.test/list", 1.0)
        with mock.patch("urllib.request.urlopen", side_effect=_http_error(404)):
            with self.assertRaises(provider_cache.ProviderFetchError) as ctx:
                provider_cache.http_conditional_fetch("https://x.test/list", 1.0)
        self.assertNotIsInstance(ctx.exception, provider_cache.TransientFetchError)


# ---------------------------------------------------------------------------
# retry / circuit breaker
# ---------------------------------------------------------------------------


class RetryPolicyTests(unittest.TestCase):
    def test_full_jitter_bounds(self) -> None:
        policy = provider_cache.RetryPolicy(attempts=5, base_delay=0.5, max_delay=2.0)

        class MaxRng:
            def uniform(self, lo: float, hi: float) -> float:
                return hi

        rng = MaxRng()
        self.assertEqual([policy.delay(n, rng) for n in range(4)], [0.5, 1.0, 2.0, 2.0])
        for n in range(6):
            self.assertTrue(0.0 <= policy.delay(n) <= 2.0)


class CircuitBreakerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.t = 100.0
        self.cb = provider_cache.CircuitBreaker(threshold=2, cooldown=30.0, clock=lambda: self.t)

    def test_closed_open_half_open_closed(self) -> None:
        self.assertEqual(self.cb.state, "closed")
        self.cb.record_failure("boom")
        self.assertEqual(self.cb.state, "closed")
        self.assertTrue(self.cb.allow())
        self.cb.record_failure("boom2")
        self.assertEqual(self.cb.state, "open")
        self.assertFalse(self.cb.allow())
        snap = self.cb.snapshot()
        self.assertEqual(snap["consecutive_failures"], 2)
        self.assertEqual(snap["retry_in_s"], 30.0)
        self.assertEqual(snap["last_error"], "boom2")

        self.t += 30.0
        self.assertEqual(self.cb.state, "half-open")
        self.assertTrue(self.cb.allow())  # the single trial
        self.assertFalse(self.cb.allow())  # concurrent callers wait
        self.cb.record_success()
        self.assertEqual(self.cb.state, "closed")
        self.assertIsNone(self.cb.snapshot()["last_error"])

    def test_half_open_failure_reopens(self) -> None:
        self.cb.record_failure()
        self.cb.record_failure()
        self.t += 31
        self.assertTrue(self.cb.allow())
        self.cb.record_failure("still down")
        self.assertEqual(self.cb.state, "open")
        self.t += 29
        self.assertFalse(self.cb.allow())
        self.t += 1
        self.assertEqual(self.cb.state, "half-open")

    def test_reset(self) -> None:
        self.cb.record_failure()
        self.cb.record_failure()
        self.cb.reset()
        self.assertEqual(self.cb.state, "closed")
        self.assertTrue(self.cb.allow())


# ---------------------------------------------------------------------------
# disk cache
# ---------------------------------------------------------------------------


class DiskCacheTests(_TmpDirCase):
    def test_write_read_roundtrip_atomic(self) -> None:
        cache = provider_cache.DiskCache(self.tmp / "c")
        self.assertIsNone(cache.read("list.json"))
        self.assertTrue(cache.write("list.json", '{"a":1}', url="https://u", etag='"e"', last_modified="LM"))
        entry = cache.read("list.json")
        self.assertEqual(entry.text, '{"a":1}')
        self.assertEqual((entry.etag, entry.last_modified, entry.url), ('"e"', "LM", "https://u"))
        self.assertLess(entry.age(), 5)
        leftovers = [p.name for p in (self.tmp / "c").iterdir() if p.name.startswith(".")]
        self.assertEqual(leftovers, [])
        meta = json.loads(cache.meta_path("list.json").read_text())
        self.assertEqual(meta["bytes"], 7)

    def test_write_mode_and_no_create_dir(self) -> None:
        cache = provider_cache.DiskCache(self.tmp / "missing")
        self.assertFalse(cache.write("x", "data", create_dir=False))
        cache = provider_cache.DiskCache(self.tmp)
        self.assertTrue(cache.write("secret", "data", mode=0o600))
        self.assertEqual(cache.path("secret").stat().st_mode & 0o777, 0o600)

    def test_empty_body_and_corrupt_meta(self) -> None:
        cache = provider_cache.DiskCache(self.tmp)
        cache.path("empty").write_text("   ")
        self.assertIsNone(cache.read("empty"))
        cache.path("body").write_text("ok")
        cache.meta_path("body").write_text("{not json")
        entry = cache.read("body")
        self.assertEqual((entry.text, entry.etag), ("ok", ""))

    def test_touch_refreshes_mtime_and_validators(self) -> None:
        cache = provider_cache.DiskCache(self.tmp)
        cache.write("doc", "body", etag='"old"')
        os.utime(cache.path("doc"), (NOW - 10_000, time.time() - 10_000))
        self.assertGreater(cache.read("doc").age(), 9000)
        cache.touch("doc", etag='"new"')
        entry = cache.read("doc")
        self.assertLess(entry.age(), 5)
        self.assertEqual(entry.etag, '"new"')
        cache.touch("absent")  # never raises

    def test_entries_and_clear(self) -> None:
        cache = provider_cache.DiskCache(self.tmp)
        cache.write("vpngate.csv", "HostName", etag='"e1"')
        cache.write("riseup_service.json", "{}")
        (self.tmp / "riseup_creds.json").write_text("secret")
        (self.tmp / ".tmpfile").write_text("x")
        names = [row["name"] for row in cache.entries()]
        self.assertEqual(names, ["riseup_service.json", "vpngate.csv"])
        row = [r for r in cache.entries() if r["name"] == "vpngate.csv"][0]
        self.assertEqual(row["etag"], '"e1"')
        self.assertEqual(row["bytes"], 8)
        self.assertTrue(cache.clear("vpngate.csv"))
        self.assertFalse(cache.path("vpngate.csv").exists())
        self.assertFalse(cache.meta_path("vpngate.csv").exists())
        self.assertFalse(cache.clear("vpngate.csv"))
        self.assertEqual(provider_cache.DiskCache(self.tmp / "nope").entries(), [])


# ---------------------------------------------------------------------------
# fetch_cached
# ---------------------------------------------------------------------------


class FetchCachedTests(_TmpDirCase):
    def setUp(self) -> None:
        super().setUp()
        self.sleeps: List[float] = []
        patcher = mock.patch.object(provider_cache, "_sleep", side_effect=self.sleeps.append)
        patcher.start()
        self.addCleanup(patcher.stop)
        env = mock.patch.dict(os.environ, {provider_cache.ENV_SWR: ""})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(provider_cache.wait_for_revalidations, 5.0)

    def _age(self, name: str, seconds: float) -> None:
        then = time.time() - seconds
        os.utime(self.tmp / name, (then, then))

    def _call(self, **kw: Any) -> provider_cache.CachedFetch:
        base = dict(cache_dir=self.tmp, name="doc", urls=["https://a.test", "https://b.test"], ttl=60.0, timeout=1.0)
        base.update(kw)
        return provider_cache.fetch_cached(**base)

    def test_miss_fetches_and_writes(self) -> None:
        def conditional(url: str, timeout: float, **kw: Any) -> provider_cache.FetchResult:
            self.assertEqual(kw, {"etag": "", "last_modified": ""})
            return provider_cache.FetchResult(200, "fresh", etag='"1"', url=url)

        result = self._call(conditional=conditional)
        self.assertEqual((result.source, result.text, result.url), ("network", "fresh", "https://a.test"))
        self.assertEqual(provider_cache.DiskCache(self.tmp).read("doc").etag, '"1"')
        self.assertEqual(provider_cache.last_fetch_status()[str(self.tmp / "doc")]["source"], "network")

    def test_fresh_hit_skips_network(self) -> None:
        provider_cache.DiskCache(self.tmp).write("doc", "cached")
        conditional = mock.Mock(side_effect=AssertionError("network used"))
        result = self._call(conditional=conditional)
        self.assertEqual((result.source, result.text), ("cache", "cached"))
        conditional.assert_not_called()

    def test_invalid_cached_copy_is_refetched(self) -> None:
        provider_cache.DiskCache(self.tmp).write("doc", "garbage")

        def validate(text: str) -> None:
            if "HostName" not in text:
                raise ValueError("bad payload")

        result = self._call(fetcher=lambda url, t: "HostName,ok", validate=validate)
        self.assertEqual((result.source, result.text), ("network", "HostName,ok"))

    def test_conditional_304_revalidates(self) -> None:
        provider_cache.DiskCache(self.tmp).write("doc", "body", url="https://a.test", etag='"v1"')
        self._age("doc", 1000)
        seen: Dict[str, Any] = {}

        def conditional(url: str, timeout: float, **kw: Any) -> provider_cache.FetchResult:
            seen.update(kw)
            return provider_cache.FetchResult(304, etag='"v1"', url=url)

        result = self._call(conditional=conditional, swr=0)
        self.assertEqual((result.source, result.text), ("revalidated", "body"))
        self.assertEqual(seen["etag"], '"v1"')
        self.assertLess(provider_cache.DiskCache(self.tmp).read("doc").age(), 5)

    def test_validators_not_sent_to_other_url(self) -> None:
        provider_cache.DiskCache(self.tmp).write("doc", "body", url="https://other.test", etag='"v1"')
        self._age("doc", 1000)
        seen: List[Dict[str, Any]] = []

        def conditional(url: str, timeout: float, **kw: Any) -> provider_cache.FetchResult:
            seen.append(kw)
            return provider_cache.FetchResult(200, "new", url=url)

        self._call(conditional=conditional, swr=0)
        self.assertEqual(seen[0]["etag"], "")

    def test_stale_while_revalidate(self) -> None:
        provider_cache.DiskCache(self.tmp).write("doc", "old")
        self._age("doc", 90)  # ttl 60, swr window 60
        gate = threading.Event()

        def conditional(url: str, timeout: float, **kw: Any) -> provider_cache.FetchResult:
            gate.wait(2)
            return provider_cache.FetchResult(200, "new", url=url)

        result = self._call(conditional=conditional)
        self.assertEqual((result.source, result.text), ("stale", "old"))
        gate.set()
        provider_cache.wait_for_revalidations(5)
        self.assertEqual(provider_cache.DiskCache(self.tmp).read("doc").text, "new")
        self.assertEqual(self._call(conditional=conditional).source, "cache")

    def test_swr_disabled_by_env(self) -> None:
        provider_cache.DiskCache(self.tmp).write("doc", "old")
        self._age("doc", 90)
        with mock.patch.dict(os.environ, {provider_cache.ENV_SWR: "off"}):
            result = self._call(fetcher=lambda url, t: "new")
        self.assertEqual(result.source, "network")

    def test_stale_on_error_serves_snapshot_fast(self) -> None:
        provider_cache.DiskCache(self.tmp).write("doc", "snapshot")
        self._age("doc", 10_000)
        calls: List[str] = []

        def conditional(url: str, timeout: float, **kw: Any) -> provider_cache.FetchResult:
            calls.append(url)
            raise provider_cache.TransientFetchError("down")

        result = self._call(conditional=conditional)
        self.assertEqual((result.source, result.text), ("offline", "snapshot"))
        self.assertIn("down", result.error)
        self.assertEqual(calls, ["https://a.test", "https://b.test"])  # one round, no backoff
        self.assertEqual(self.sleeps, [])

    def test_transient_retries_with_backoff_then_mirror(self) -> None:
        calls: List[str] = []

        def conditional(url: str, timeout: float, **kw: Any) -> provider_cache.FetchResult:
            calls.append(url)
            if len(calls) < 5:
                raise provider_cache.TransientFetchError("flaky")
            return provider_cache.FetchResult(200, "finally", url=url)

        policy = provider_cache.RetryPolicy(attempts=3, base_delay=0.1, max_delay=1.0)
        result = self._call(conditional=conditional, retry=policy)
        self.assertEqual((result.source, result.text, result.url), ("network", "finally", "https://a.test"))
        self.assertEqual(len(calls), 5)
        self.assertEqual(len(self.sleeps), 2)
        self.assertTrue(all(0 <= s <= 0.2 for s in self.sleeps))

    def test_permanent_error_does_not_retry(self) -> None:
        calls: List[str] = []

        def conditional(url: str, timeout: float, **kw: Any) -> provider_cache.FetchResult:
            calls.append(url)
            raise provider_cache.ProviderFetchError("HTTP 404")

        with self.assertRaises(provider_cache.ProviderFetchError):
            self._call(conditional=conditional)
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.sleeps, [])

    def test_validator_error_is_reraised(self) -> None:
        class Bad(Exception):
            pass

        def validate(text: str) -> None:
            raise Bad("invalid")

        with self.assertRaises(Bad):
            self._call(fetcher=lambda u, t: "x", validate=validate)

    def test_use_cache_false_never_writes(self) -> None:
        result = self._call(fetcher=lambda u, t: "x", use_cache=False)
        self.assertEqual(result.source, "network")
        self.assertFalse((self.tmp / "doc").exists())

    def test_circuit_breaker_integration(self) -> None:
        breaker = provider_cache.CircuitBreaker(threshold=1, cooldown=60)
        failing = mock.Mock(side_effect=provider_cache.TransientFetchError("down"))
        policy = provider_cache.RetryPolicy(attempts=1)
        with self.assertRaises(provider_cache.TransientFetchError):
            self._call(conditional=failing, breaker=breaker, retry=policy)
        self.assertEqual(breaker.state, "open")
        failing.reset_mock()
        with self.assertRaises(provider_cache.CircuitOpenError):
            self._call(conditional=failing, breaker=breaker, retry=policy)
        failing.assert_not_called()

        provider_cache.DiskCache(self.tmp).write("doc", "snapshot")
        self._age("doc", 90)  # in the SWR window, but the open circuit forces a sync path
        result = self._call(conditional=failing, breaker=breaker)
        self.assertEqual((result.source, result.text), ("offline", "snapshot"))
        self.assertEqual(result.extra["circuit"]["state"], "open")
        failing.assert_not_called()

    def test_swr_window_spans_several_ttls(self) -> None:
        provider_cache.DiskCache(self.tmp).write("doc", "old")
        # ttl 60: a copy three TTLs old is still served at once while it refreshes.
        self._age("doc", 60 * provider_cache.DEFAULT_SWR_FACTOR + 30)
        result = self._call(fetcher=lambda url, t: "new")
        self.assertEqual((result.source, result.text), ("stale", "old"))

    def test_stale_snapshot_caps_each_url_timeout(self) -> None:
        provider_cache.DiskCache(self.tmp).write("doc", "snapshot")
        self._age("doc", 10_000)
        timeouts: List[float] = []

        def conditional(url: str, timeout: float, **kw: Any) -> provider_cache.FetchResult:
            timeouts.append(timeout)
            raise provider_cache.TransientFetchError("down")

        result = self._call(conditional=conditional, timeout=30.0)
        self.assertEqual(result.source, "offline")
        self.assertEqual(len(timeouts), 2)
        self.assertTrue(all(t <= provider_cache.STALE_URL_TIMEOUT for t in timeouts), timeouts)

    def test_stale_snapshot_round_stops_when_budget_is_spent(self) -> None:
        provider_cache.DiskCache(self.tmp).write("doc", "snapshot")
        self._age("doc", 10_000)
        calls: List[str] = []
        # A fake clock: each hung URL costs exactly 0.15 s, so a loaded CI
        # runner cannot overshoot the budget on the first URL.
        now = [1000.0]

        def conditional(url: str, timeout: float, **kw: Any) -> provider_cache.FetchResult:
            calls.append(url)
            now[0] += 0.15
            raise provider_cache.TransientFetchError("hung")

        urls = ["https://a.test", "https://b.test", "https://c.test", "https://d.test"]
        with mock.patch.object(provider_cache.time, "monotonic", side_effect=lambda: now[0]):
            result = self._call(conditional=conditional, urls=urls, budget=0.25)
        self.assertEqual((result.source, result.text), ("offline", "snapshot"))
        self.assertEqual(calls, urls[:2])  # c and d never tried

    def test_budget_without_snapshot_skips_retries_it_cannot_afford(self) -> None:
        calls: List[float] = []

        def conditional(url: str, timeout: float, **kw: Any) -> provider_cache.FetchResult:
            calls.append(timeout)
            raise provider_cache.TransientFetchError("down")

        self.sleeps.clear()
        policy = provider_cache.RetryPolicy(attempts=3, base_delay=5.0, max_delay=5.0)
        with mock.patch.object(provider_cache.random, "uniform", return_value=5.0):
            with self.assertRaises(provider_cache.TransientFetchError):
                self._call(conditional=conditional, retry=policy, budget=1.0)
        self.assertEqual(len(calls), 2)  # one round over both URLs
        self.assertEqual(self.sleeps, [])  # a 5 s backoff does not fit a 1 s budget
        self.assertTrue(all(t <= 1.0 for t in calls))

    def test_background_revalidation_keeps_the_full_timeout(self) -> None:
        provider_cache.DiskCache(self.tmp).write("doc", "old")
        self._age("doc", 90)
        seen: List[float] = []

        def conditional(url: str, timeout: float, **kw: Any) -> provider_cache.FetchResult:
            seen.append(timeout)
            return provider_cache.FetchResult(200, "new", url=url)

        self.assertEqual(self._call(conditional=conditional, timeout=30.0).source, "stale")
        provider_cache.wait_for_revalidations(5)
        self.assertEqual(seen, [30.0])


# ---------------------------------------------------------------------------
# scoring
# ---------------------------------------------------------------------------


class RelayKeyTests(unittest.TestCase):
    def test_keys(self) -> None:
        self.assertEqual(scoring.relay_key("1.2.3.4"), "vpngate:1.2.3.4")
        self.assertEqual(scoring.relay_key("RiseUp:5.6.7.8"), "riseup:5.6.7.8")
        self.assertEqual(scoring.relay_key("vpngate:1.2.3.4:443:tcp"), "vpngate:1.2.3.4")
        self.assertEqual(scoring.relay_key("vpngate-mirror:9.9.9.9"), "vpngate-mirror:9.9.9.9")
        self.assertEqual(scoring.relay_key("1.2.3.4", provider="CoopVPN"), "coopvpn:1.2.3.4")
        self.assertEqual(scoring.relay_key(_server("4.4.4.4", "riseup", port=443)), "riseup:4.4.4.4")
        self.assertEqual(scoring.relay_key({"hostname": "h.example", "provider": "coopvpn"}), "coopvpn:h.example")
        self.assertEqual(scoring.relay_key({"ip": "1.1.1.1"}), "vpngate:1.1.1.1")


class ScoringStoreTests(_TmpDirCase):
    def setUp(self) -> None:
        super().setUp()
        self.path = self.tmp / "rep.json"
        self.store = scoring.ReputationStore(self.path)

    def test_beta_posterior_and_lift(self) -> None:
        self.assertEqual(self.store.lift("vpngate:1.1.1.1", now=NOW), 0.0)
        for _ in range(3):
            self.store.record("vpngate:1.1.1.1", "success", now=NOW)
        self.store.record("vpngate:1.1.1.1", "failure", now=NOW, error="TLS handshake failed")
        # (3 + 2*0.6) / (4 + 2) = 0.7
        info = self.store.explain("vpngate:1.1.1.1", now=NOW)
        self.assertAlmostEqual(info["reliability"], 0.7, places=4)
        self.assertAlmostEqual(info["lift"], 0.1, places=4)
        self.assertAlmostEqual(self.store.lift("vpngate:1.1.1.1", now=NOW), 0.1, places=4)
        self.assertAlmostEqual(info["confidence"], 4 / 6, places=3)
        self.assertEqual((info["successes"], info["failures"], info["drops"]), (3, 1, 0))
        self.assertEqual(self.store.get("vpngate:1.1.1.1")["last_error"], "TLS handshake failed")

    def test_drop_counts_half_failure(self) -> None:
        self.store.record("riseup:2.2.2.2", "drop", now=NOW)
        # (0 + 2*0.8) / (0.5 + 2) = 0.64
        self.assertAlmostEqual(self.store.reliability("riseup:2.2.2.2", now=NOW), 0.64, places=4)

    def test_half_life_decay(self) -> None:
        self.store.record("vpngate:3.3.3.3", "failure", now=NOW)
        fresh = self.store.lift("vpngate:3.3.3.3", now=NOW)
        later = self.store.lift("vpngate:3.3.3.3", now=NOW + scoring.HALF_LIFE_S)
        # one failure at weight 1: (1.2)/(3) - 0.6 ; at weight 0.5: 1.2/2.5 - 0.6
        self.assertAlmostEqual(fresh, 1.2 / 3 - 0.6, places=4)
        self.assertAlmostEqual(later, 1.2 / 2.5 - 0.6, places=4)
        self.assertLess(abs(later), abs(fresh))
        self.assertAlmostEqual(scoring._decay(scoring.HALF_LIFE_S * 2), 0.25)
        self.assertEqual(scoring._decay(-5), 1.0)

    def test_record_validation(self) -> None:
        with self.assertRaises(ValueError):
            self.store.record("vpngate:1.1.1.1", "exploded")
        with self.assertRaises(ValueError):
            self.store.record({"provider": "riseup"}, "success")
        summary = scoring.record_outcome(
            _server("5.5.5.5", "coopvpn"), "connected", connect_ms=2000, rtt_ms=40, throughput_mbps=25,
            now=NOW, store=self.store,
        )
        self.assertEqual(summary["key"], "coopvpn:5.5.5.5")
        self.assertEqual(summary["country"], "US")
        self.assertEqual(summary["rtt_source"], "history")
        self.assertEqual(summary["connect_ms"], 2000.0)
        self.assertEqual(summary["throughput_mbps"], 25.0)
        # measurement-only samples do not count as attempts
        self.store.record("coopvpn:5.5.5.5", "sample", rtt_ms=float("nan"), now=NOW)
        self.assertEqual(self.store.explain("coopvpn:5.5.5.5", now=NOW)["successes"], 1)

    def test_score_components(self) -> None:
        blank = self.store.explain("vpngate:8.8.8.8", now=NOW)
        # 0.55*0.6 + 0.3*0.5 + 0.1*0.5 + 0.05*0.5 = 0.555
        self.assertEqual(blank["score"], 55.5)
        self.assertFalse(blank["has_history"])
        self.assertEqual(blank["rtt_source"], "none")
        probed = self.store.explain("vpngate:8.8.8.8", rtt_ms=150, now=NOW)
        self.assertEqual(probed["rtt_source"], "probe")
        self.assertEqual(probed["score"], 55.5)  # 150 ms -> latency score exactly 0.5
        reported = self.store.explain(_server("8.8.8.8", ping=50), now=NOW)
        self.assertEqual(reported["rtt_source"], "reported")
        self.assertGreater(reported["score"], blank["score"])
        self.assertEqual(scoring.score("vpngate:8.8.8.8", store=self.store), 55.5)

    def test_rank_and_record_probes(self) -> None:
        good, bad, fresh = _server("10.0.0.1"), _server("10.0.0.2"), _server("10.0.0.3")
        for _ in range(5):
            self.store.record(good, "success", now=NOW)
            self.store.record(bad, "failure", now=NOW)
        self.assertEqual(self.store.rank([bad, fresh, good], now=NOW), [good, fresh, bad])
        probes = {latency.server_probe_key(fresh): _probe("10.0.0.3", 25)}
        count = scoring.record_probes([fresh, fresh, bad], probes, now=NOW, store=self.store)
        self.assertEqual(count, 1)
        self.assertEqual(self.store.get(fresh)["rtt_ms"], [[NOW, 25.0]])
        # dict servers can be ranked with probes too
        as_dict = {"provider": "vpngate", "ip": "10.0.0.3", "port": 1194, "proto": "udp"}
        self.assertEqual(scoring._probe_rtt(as_dict, probes), 25.0)
        self.assertIsNone(scoring._probe_rtt("vpngate:10.0.0.3", probes))

    def test_forget(self) -> None:
        for key in ("vpngate:1.1.1.1", "riseup:1.1.1.1", "riseup:2.2.2.2", "coopvpn:3.3.3.3"):
            self.store.record(key, "success", now=NOW)
        self.assertEqual(self.store.forget(["vpngate:1.1.1.1"]), 1)
        self.assertEqual(self.store.forget(["2.2.2.2"]), 1)  # bare relay matches any provider
        self.assertEqual(self.store.forget(provider="coopvpn"), 1)
        self.assertEqual(self.store.forget([]), 0)
        self.assertEqual([r["key"] for r in self.store.records(now=NOW)], ["riseup:1.1.1.1"])
        self.assertEqual(scoring.forget(store=self.store), 1)
        self.assertFalse(self.store.has_history())

    def test_pruning_bounds(self) -> None:
        with mock.patch.object(scoring, "MAX_RELAYS", 3), mock.patch.object(scoring, "MAX_EVENTS", 4), \
                mock.patch.object(scoring, "MAX_SAMPLES", 2):
            for i in range(5):
                self.store.record(f"vpngate:10.1.0.{i}", "success", now=NOW + i)
            for i in range(6):
                self.store.record("vpngate:10.1.0.4", "failure", rtt_ms=i + 1, now=NOW + 10 + i)
        data = json.loads(self.path.read_text())
        self.assertEqual(sorted(data["relays"]), ["vpngate:10.1.0.2", "vpngate:10.1.0.3", "vpngate:10.1.0.4"])
        rec = data["relays"]["vpngate:10.1.0.4"]
        self.assertEqual(len(rec["events"]), 4)
        self.assertEqual(len(rec["rtt_ms"]), 2)
        self.assertEqual(rec["totals"], {"success": 1, "failure": 6})
        # records older than MAX_AGE_S fall out on the next write
        self.store.record("vpngate:9.9.9.9", "success", now=NOW + scoring.MAX_AGE_S + 100)
        self.assertEqual(list(json.loads(self.path.read_text())["relays"]), ["vpngate:9.9.9.9"])

    def test_corrupt_json_resilience(self) -> None:
        self.path.write_text("{definitely not json")
        self.assertEqual(self.store.records(now=NOW), [])
        self.store.record("vpngate:1.1.1.1", "success", now=NOW)
        self.assertEqual(len(self.store.records(now=NOW)), 1)

        self.path.write_text(json.dumps({"relays": [1, 2]}))
        self.assertEqual(self.store.records(now=NOW), [])

        self.path.write_text(json.dumps({"version": 1, "relays": {
            "vpngate:1.1.1.1": {"last_seen": "bogus", "events": 5, "totals": [1], "rtt_ms": "x"},
            "riseup:2.2.2.2": {"events": [[NOW, "s"], ["bad"], [NOW, "zzz"], "junk"],
                               "totals": {"success": "many", "failure": 2}},
            "nocolon": {},
            "coopvpn:3.3.3.3": "not a dict",
        }}))
        store = scoring.ReputationStore(self.path)  # fresh instance, no in-memory cache
        rows = {r["key"]: r for r in store.records(now=NOW)}
        self.assertEqual(sorted(rows), ["riseup:2.2.2.2", "vpngate:1.1.1.1"])
        self.assertEqual(rows["riseup:2.2.2.2"]["failures"], 2)
        self.assertEqual(rows["riseup:2.2.2.2"]["successes"], 0)
        self.assertGreater(store.lift("riseup:2.2.2.2", now=NOW), 0)
        self.assertEqual(store.lift("vpngate:1.1.1.1", now=NOW), 0.0)
        store.record("vpngate:1.1.1.1", "success", now=NOW)  # must not crash in pruning
        self.assertEqual(store.explain("vpngate:1.1.1.1", now=NOW)["successes"], 1)

    def test_unwritable_store_never_raises(self) -> None:
        blocker = self.tmp / "file"
        blocker.write_text("x")
        store = scoring.ReputationStore(blocker / "sub" / "rep.json")
        summary = store.record("vpngate:1.1.1.1", "success", now=NOW)
        self.assertEqual(summary["successes"], 1)

    def test_reloads_when_another_process_writes(self) -> None:
        other = scoring.ReputationStore(self.path)
        self.store.record("vpngate:1.1.1.1", "success", now=NOW)
        self.assertTrue(other.has_history())
        time.sleep(0.01)
        other.record("vpngate:2.2.2.2", "success", now=NOW)
        os.utime(self.path, (time.time() + 5, time.time() + 5))  # mtime granularity guard
        self.assertEqual(len(self.store.records(now=NOW)), 2)

    def test_configure_and_env(self) -> None:
        with mock.patch.object(scoring, "_DEFAULT", None):
            store = scoring.configure(self.tmp / "x.json")
            self.assertIs(scoring.default_store(), store)
            self.assertEqual(store.path, self.tmp / "x.json")
        with mock.patch.dict(os.environ, {scoring.ENV_ENABLE: "yes"}):
            self.assertTrue(scoring.enabled_by_env())
        with mock.patch.dict(os.environ, {scoring.ENV_ENABLE: ""}):
            self.assertFalse(scoring.enabled_by_env())


class LatencyReputationIntegrationTests(_TmpDirCase):
    def setUp(self) -> None:
        super().setUp()
        self.store = scoring.ReputationStore(self.tmp / "rep.json")
        self.a = _server("10.9.0.1")
        self.b = _server("10.9.0.2")
        self.c = _server("10.9.0.3")
        self.probes = {
            latency.server_probe_key(self.a): _probe("10.9.0.1", 41),
            latency.server_probe_key(self.b): _probe("10.9.0.2", 45),
            latency.server_probe_key(self.c): _probe("10.9.0.3", 90),
        }

    def test_no_history_keeps_plain_order(self) -> None:
        plain = latency.rank_servers_by_latency([self.c, self.b, self.a], probes=self.probes, reputation=False)
        self.assertEqual(plain, [self.a, self.b, self.c])
        self.assertEqual(
            latency.rank_servers_by_latency([self.c, self.b, self.a], probes=self.probes, reputation=self.store),
            plain,
        )

    def test_lift_breaks_ties_within_bucket_only(self) -> None:
        for _ in range(4):
            self.store.record(self.b, "success")
            self.store.record(self.a, "failure")
            self.store.record(self.c, "success")
        ranked = latency.rank_servers_by_latency([self.a, self.b, self.c], probes=self.probes, reputation=self.store)
        # a and b share the 40-59 ms bucket; c is far slower and stays last.
        self.assertEqual(ranked, [self.b, self.a, self.c])

    def test_bad_servers_still_win_over_reputation(self) -> None:
        for _ in range(4):
            self.store.record(self.b, "success")
        ranked = latency.rank_servers_by_latency(
            [self.a, self.b], probes=self.probes, reputation=self.store, bad_servers={"10.9.0.2"}
        )
        self.assertEqual(ranked, [self.a, self.b])

    def test_env_opt_in_uses_default_store(self) -> None:
        for _ in range(4):
            self.store.record(self.b, "success")
        with mock.patch.object(scoring, "_DEFAULT", self.store):
            with mock.patch.dict(os.environ, {scoring.ENV_ENABLE: "1"}):
                on = latency.rank_servers_by_latency([self.a, self.b], probes=self.probes)
            with mock.patch.dict(os.environ, {scoring.ENV_ENABLE: "0"}):
                off = latency.rank_servers_by_latency([self.a, self.b], probes=self.probes)
            self.assertEqual(latency.rank_servers_by_latency([self.a, self.b], probes=self.probes, reputation=True), on)
        self.assertEqual(on, [self.b, self.a])
        self.assertEqual(off, [self.a, self.b])

    def test_broken_store_falls_back(self) -> None:
        class Broken:
            def lift(self, server: Any) -> float:
                raise RuntimeError("boom")

        ranked = latency.rank_servers_by_latency([self.b, self.a], probes=self.probes, reputation=Broken())
        self.assertEqual(ranked, [self.a, self.b])


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class ReputationCliTests(_TmpDirCase):
    def setUp(self) -> None:
        super().setUp()
        self.rep = self.tmp / "rep.json"
        self.store = scoring.ReputationStore(self.rep)
        self.store.record("vpngate:1.1.1.1", "success", rtt_ms=30)
        self.store.record("vpngate:1.1.1.1", "success")
        self.store.record("riseup:2.2.2.2", "failure", error="timeout")
        self.store.record("coopvpn:3.3.3.3", "success")
        self.cache_dir = self.tmp / "cache"
        cache = provider_cache.DiskCache(self.cache_dir)
        cache.write("vpngate.csv", "HostName", etag='"abc"')
        cache.write("riseup_service.json", "{}", last_modified="LM")
        cache.write("coopvpn_service.json", "{}")
        cache.write("coopvpn_gateways.json", "{}")
        (self.cache_dir / "riseup_creds.json").write_text("cert")

    def run_cli(self, *argv: str) -> tuple:
        from us_proxy import cli

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_list_json_sorted_filtered_limited(self) -> None:
        code, out, _ = self.run_cli("reputation", "list", "--file", str(self.rep), "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        keys = [r["key"] for r in payload["records"]]
        self.assertEqual(set(keys), {"vpngate:1.1.1.1", "riseup:2.2.2.2", "coopvpn:3.3.3.3"})
        scores = [r["score"] for r in payload["records"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        code, out, _ = self.run_cli("reputation", "list", "--file", str(self.rep), "--provider", "RISEUP", "--json")
        self.assertEqual([r["key"] for r in json.loads(out)["records"]], ["riseup:2.2.2.2"])
        code, out, _ = self.run_cli("reputation", "list", "--file", str(self.rep), "--limit", "1", "--json")
        self.assertEqual(json.loads(out)["count"], 1)

    def test_list_text(self) -> None:
        code, out, _ = self.run_cli("reputation", "list", "--file", str(self.rep))
        self.assertEqual(code, 0)
        self.assertIn("vpngate:1.1.1.1", out)
        self.assertIn("2/0/0", out)
        code, out, _ = self.run_cli("reputation", "list", "--file", str(self.tmp / "none.json"))
        self.assertIn("No relay history", out)

    def test_show(self) -> None:
        code, out, _ = self.run_cli("reputation", "show", "riseup:2.2.2.2", "--file", str(self.rep), "--json")
        self.assertEqual(code, 0)
        detail = json.loads(out)["explain"]
        self.assertEqual(detail["key"], "riseup:2.2.2.2")
        self.assertEqual(detail["last_error"], "timeout")
        self.assertLess(detail["lift"], 0)
        code, out, _ = self.run_cli("reputation", "show", "1.1.1.1", "--file", str(self.rep))
        self.assertEqual(code, 0)
        self.assertIn("reliability", out)
        self.assertIn("(history)", out)
        code, out, err = self.run_cli("reputation", "show", "9.9.9.9", "--file", str(self.rep))
        self.assertEqual(code, 1)
        self.assertIn("No history", err)

    def test_forget(self) -> None:
        code, out, err = self.run_cli("reputation", "forget", "--file", str(self.rep))
        self.assertEqual(code, 1)
        self.assertIn("Nothing to forget", err)
        code, out, _ = self.run_cli("reputation", "forget", "--all", "--provider", "riseup", "--file", str(self.rep), "--json")
        self.assertEqual((code, json.loads(out)["ok"]), (1, False))
        code, out, _ = self.run_cli("reputation", "forget", "vpngate:1.1.1.1", "--file", str(self.rep), "--json")
        self.assertEqual((code, json.loads(out)), (0, {"ok": True, "removed": 1}))
        code, out, _ = self.run_cli("reputation", "forget", "--provider", "riseup", "--file", str(self.rep))
        self.assertIn("Forgot 1 relay record.", out)
        code, out, _ = self.run_cli("reputation", "forget", "--all", "--file", str(self.rep), "--json")
        self.assertEqual(json.loads(out)["removed"], 1)
        self.assertFalse(scoring.ReputationStore(self.rep).has_history())

    def test_cache_status(self) -> None:
        code, out, _ = self.run_cli("cache", "status", "--cache-dir", str(self.cache_dir), "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        by_name = {e["name"]: e for e in payload["entries"]}
        self.assertEqual(
            sorted(by_name), ["coopvpn_gateways.json", "coopvpn_service.json", "riseup_service.json", "vpngate.csv"]
        )
        self.assertEqual(by_name["vpngate.csv"]["etag"], '"abc"')
        self.assertEqual(by_name["vpngate.csv"]["provider"], "vpngate")
        self.assertEqual(by_name["riseup_service.json"]["last_modified"], "LM")
        self.assertEqual(set(payload["circuits"]), set(vpn_providers.PROVIDERS))
        self.assertIn("state", payload["circuits"]["vpngate"]["circuit"])
        self.assertIsInstance(payload["fetch_status"], dict)
        code, out, _ = self.run_cli("cache", "status", "--cache-dir", str(self.cache_dir))
        self.assertIn("etag \"abc\"", out)
        self.assertIn("CIRCUIT", out)

    def test_cache_clear_provider_and_all(self) -> None:
        code, out, _ = self.run_cli("cache", "clear", "--provider", "coopvpn", "--cache-dir", str(self.cache_dir), "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["count"], 2)
        self.assertFalse((self.cache_dir / "coopvpn_service.json").exists())
        self.assertFalse((self.cache_dir / "coopvpn_service.json.meta.json").exists())
        self.assertTrue((self.cache_dir / "vpngate.csv").exists())

        code, out, err = self.run_cli("cache", "clear", "--provider", "nope", "--cache-dir", str(self.cache_dir))
        self.assertEqual(code, 1)
        self.assertIn("Unknown VPN provider", err)

        (self.cache_dir / "orphan.json.meta.json").write_text("{}")
        code, out, _ = self.run_cli("cache", "clear", "--cache-dir", str(self.cache_dir))
        self.assertEqual(code, 0)
        remaining = sorted(p.name for p in self.cache_dir.iterdir())
        self.assertEqual(remaining, ["riseup_creds.json"])  # credentials survive
        code, out, _ = self.run_cli("cache", "clear", "--cache-dir", str(self.cache_dir))
        self.assertIn("Nothing to clear", out)

    def test_bare_group_prints_help(self) -> None:
        code, out, _ = self.run_cli("reputation")
        self.assertEqual(code, 2)
        self.assertIn("list", out)


# ---------------------------------------------------------------------------
# web routes
# ---------------------------------------------------------------------------


class ReputationRouteTests(_TmpDirCase):
    def setUp(self) -> None:
        super().setUp()
        self.store = scoring.ReputationStore(self.tmp / "rep.json")
        self.store.record("vpngate:1.1.1.1", "success")
        self.store.record("riseup:2.2.2.2", "failure")
        self.store.record("riseup:4.4.4.4", "success")
        patcher = mock.patch.object(scoring, "_DEFAULT", self.store)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.get_routes, self.post_routes = load_routes(refresh=True)

    def test_registered_routes(self) -> None:
        self.assertIs(self.get_routes["/api/reputation"], reputation_ext.GET_ROUTES["/api/reputation"])
        self.assertIn("/api/cache", self.get_routes)
        self.assertIn("/api/reputation/forget", self.post_routes)
        self.assertEqual(set(reputation_ext.GET_ROUTES), {"/api/reputation", "/api/cache"})
        self.assertEqual(set(reputation_ext.POST_ROUTES), {"/api/reputation/forget"})

    def test_get_reputation(self) -> None:
        handler = self.get_routes["/api/reputation"]
        payload = handler(None, None, {})
        self.assertTrue(payload["ok"])
        self.assertEqual(len(payload["records"]), 3)
        payload = handler(None, None, {"provider": ["riseup"], "limit": ["1"]})
        self.assertEqual(len(payload["records"]), 1)
        self.assertEqual(payload["records"][0]["key"], "riseup:4.4.4.4")
        with self.assertRaises(ValueError):
            handler(None, None, {"limit": ["many"]})

    def test_forget(self) -> None:
        handler = self.post_routes["/api/reputation/forget"]
        with self.assertRaises(ValueError):
            handler(None, None, {})
        with self.assertRaises(ValueError):
            handler(None, None, {"keys": [1, 2]})
        self.assertEqual(handler(None, None, {"keys": ["vpngate:1.1.1.1"]}), {"ok": True, "removed": 1})
        self.assertEqual(handler(None, None, {"key": "riseup:2.2.2.2"}), {"ok": True, "removed": 1})
        self.assertEqual(handler(None, None, {"provider": "riseup"}), {"ok": True, "removed": 1})
        self.store.record("coopvpn:3.3.3.3", "success")
        self.assertEqual(handler(None, None, {"all": True}), {"ok": True, "removed": 1})

    def test_get_cache(self) -> None:
        cache_dir = self.tmp / "cache"
        provider_cache.DiskCache(cache_dir).write("vpngate.csv", "HostName", etag='"z"')
        with mock.patch.object(reputation_cmd, "_cache_dirs", return_value=[cache_dir]):
            payload = self.get_routes["/api/cache"](None, None, {})
        self.assertTrue(payload["ok"])
        self.assertEqual([e["name"] for e in payload["entries"]], ["vpngate.csv"])
        self.assertEqual(payload["entries"][0]["etag"], '"z"')
        self.assertIn("fetch_status", payload)
        self.assertIn("vpngate", payload["circuits"])


if __name__ == "__main__":
    unittest.main()
