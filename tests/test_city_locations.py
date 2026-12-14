"""City / area visibility: relay location cache, payloads, CLI and PWA helpers.

Every lookup here goes through an injected fetcher or the (empty, temporary)
cache that ``conftest.py`` points the shared cache at; nothing reaches
ip-api.com.
"""

from __future__ import annotations

import argparse
import glob
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from us_proxy import cli, gateway_store, geo, latency, linux_gateway, session_log, vpn_backend, vpn_providers
from us_proxy.commands import vpn_ext

from tests.test_linux_gateway import SAMPLE_OVPN, make_gateway

PLACES_JS = Path(__file__).resolve().parent.parent / "us_proxy" / "web_ui" / "static" / "places.js"


class FakeClock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def batch_rows(table):
    """A fetcher answering from ``{ip: (city, region, cc)}``; records every call."""
    calls = []

    def fetch(ips, timeout):
        calls.append(list(ips))
        rows = []
        for ip in ips:
            if ip in table:
                city, region, cc = table[ip]
                rows.append({"status": "success", "query": ip, "city": city,
                             "regionName": region, "country": cc, "countryCode": cc})
            else:
                rows.append({"status": "fail", "query": ip, "message": "reserved range"})
        return rows

    return fetch, calls


def server(provider="vpngate", ip="45.32.10.10", *, city="", region="", cc="JP"):
    return vpn_providers.VpnServer(
        id=f"{provider}:{ip}",
        provider=provider,
        provider_name={"riseup": "RiseupVPN", "coopvpn": "CoopVPN"}.get(provider, "VPNGate"),
        hostname=f"{ip}.example.net",
        ip=ip,
        country_code=cc,
        country_name=geo.country_name(cc),
        city=city,
        region=region,
        config_ovpn=SAMPLE_OVPN,
        username="vpn" if provider.startswith("vpngate") else "",
        password="vpn" if provider.startswith("vpngate") else "",
    )


class TestFormatLocation(unittest.TestCase):
    def test_joins_parts_and_drops_blanks_and_repeats(self):
        self.assertEqual(geo.format_location("Seattle", "Washington"), "Seattle, Washington")
        self.assertEqual(geo.format_location("Singapore", "singapore", "Singapore"), "Singapore")
        self.assertEqual(geo.format_location("", None, "  Phnom   Penh "), "Phnom Penh")
        self.assertEqual(geo.format_location(), "")


class TestIpLocationCache(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "loc.json"
        self.clock = FakeClock()

    def tearDown(self):
        self.tmp.cleanup()

    def cache(self, fetch, **kw):
        return geo.IpLocationCache(self.path, fetcher=fetch, clock=self.clock, remote=True, **kw)

    def test_lookup_batches_misses_and_persists_hits_and_misses(self):
        fetch, calls = batch_rows({"45.32.10.1": ("Tokyo", "Tokyo", "JP")})
        cache = self.cache(fetch)
        found = cache.lookup(["45.32.10.1", "45.32.10.2", "10.0.0.1", "not-an-ip"])
        self.assertEqual(calls, [["45.32.10.1", "45.32.10.2"]])  # private/bogus never sent
        self.assertEqual(found["45.32.10.1"].location, "Tokyo")
        self.assertNotIn("45.32.10.2", found)

        # A fresh process reads the disk cache: no second call for either address.
        again = self.cache(fetch)
        self.assertEqual(again.get("45.32.10.1").city, "Tokyo")
        again.lookup(["45.32.10.1", "45.32.10.2"])
        self.assertEqual(len(calls), 1)

    def test_entries_expire_and_misses_retry_sooner(self):
        fetch, calls = batch_rows({"45.32.10.1": ("Osaka", "Osaka", "JP")})
        cache = self.cache(fetch)
        cache.lookup(["45.32.10.1", "45.32.10.9"])
        self.clock.now += geo.LOCATION_NEGATIVE_TTL + 1
        self.assertEqual(cache.missing(["45.32.10.1", "45.32.10.9"]), ["45.32.10.9"])
        self.clock.now += geo.LOCATION_CACHE_TTL
        self.assertIsNone(cache.get("45.32.10.1"))
        self.assertEqual(len(calls), 1)

    def test_lookup_is_bounded_to_max_batches(self):
        fetch, calls = batch_rows({})
        ips = [f"45.34.{i // 250}.{i % 250 + 1}" for i in range(250)]
        self.cache(fetch).lookup(ips, max_batches=1)
        self.assertEqual([len(c) for c in calls], [geo.LOCATION_BATCH_SIZE])

    def test_failure_backs_off_across_processes(self):
        def broken(ips, timeout):
            raise geo.GeoLookupError("offline")

        self.cache(broken).lookup(["45.32.10.1"])
        fetch, calls = batch_rows({"45.32.10.1": ("Tokyo", "", "JP")})
        # A new cache (a new CLI run) honours the saved back-off.
        self.assertEqual(self.cache(fetch).lookup(["45.32.10.1"]), {})
        self.assertEqual(calls, [])
        self.clock.now += geo.LOCATION_FAILURE_BACKOFF + 1
        self.assertIn("45.32.10.1", self.cache(fetch).lookup(["45.32.10.1"]))

    def test_remote_disabled_reads_cache_only(self):
        fetch, calls = batch_rows({"45.32.10.1": ("Tokyo", "", "JP")})
        with mock.patch.dict(os.environ, {geo.NO_REMOTE_LOCATIONS_ENV: "1"}):
            cache = geo.IpLocationCache(self.path, fetcher=fetch, clock=self.clock)
            self.assertFalse(cache.remote_enabled)
            self.assertEqual(cache.lookup(["45.32.10.1"]), {})
            self.assertFalse(cache.warm_async(["45.32.10.1"]))
        self.assertEqual(calls, [])

    def test_warm_async_runs_one_background_lookup(self):
        fetch, calls = batch_rows({"45.32.10.1": ("Tokyo", "", "JP")})
        cache = self.cache(fetch)
        self.assertTrue(cache.warm_async(["45.32.10.1"]))
        cache._warm_thread.join(5)
        self.assertEqual(cache.get("45.32.10.1").city, "Tokyo")
        self.assertFalse(cache.warm_async(["45.32.10.1"]))  # nothing left to look up
        self.assertEqual(len(calls), 1)

    def test_shared_cache_is_offline_and_temporary_under_tests(self):
        self.assertFalse(geo.LOCATION_CACHE.remote_enabled)
        self.assertNotEqual(geo.LOCATION_CACHE.path, geo.DEFAULT_LOCATION_CACHE_PATH)


class TestProviderLocations(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fetch, self.calls = batch_rows({
            "45.32.10.10": ("Tokyo", "Tokyo", "JP"),
            "45.32.10.11": ("Osaka", "Osaka", "JP"),
            "45.33.20.5": ("Seattle", "Washington", "US"),
            "45.33.20.6": ("Portland", "Oregon", "US"),
            "45.33.20.7": ("Paris", "Ile-de-France", "FR"),
        })
        self.cache = geo.IpLocationCache(
            Path(self.tmp.name) / "loc.json", fetcher=self.fetch, remote=True
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_to_dict_carries_region_and_location(self):
        data = server(city="Seattle", region="Washington", cc="US").to_dict()
        self.assertEqual((data["city"], data["region"], data["location"]), ("Seattle", "Washington", "Seattle, Washington"))
        self.assertEqual(server().to_dict()["location"], "")

    def test_enrich_fills_vpngate_city_and_respects_provider_metadata(self):
        vg = server(ip="45.32.10.10")
        rise = server("riseup", "45.33.20.5", city="Seattle", cc="US")
        other = server("coopvpn", "45.33.20.6", city="Vancouver", cc="US")  # lookup disagrees
        wrong_country = server(ip="45.33.20.7", cc="JP")  # lookup says FR
        changed = vpn_providers.enrich_locations(
            [vg, rise, other, wrong_country], network=True, cache=self.cache
        )
        self.assertEqual(changed, 2)
        self.assertEqual((vg.city, vg.region), ("Tokyo", "Tokyo"))
        self.assertEqual((rise.city, rise.region), ("Seattle", "Washington"))
        self.assertEqual((other.city, other.region), ("Vancouver", ""))
        self.assertEqual(wrong_country.city, "")
        self.assertEqual(len(self.calls), 1)

    def test_enrich_without_network_reads_only_the_cache(self):
        vg = server(ip="45.32.10.11")
        self.assertEqual(vpn_providers.enrich_locations([vg], network=False, cache=self.cache), 0)
        self.assertEqual(self.calls, [])
        self.cache.lookup(["45.32.10.11"])
        vpn_providers.enrich_locations([vg], network=False, cache=self.cache)
        self.assertEqual(vg.location, "Osaka")

    def test_enrich_bounds_network_lookups(self):
        servers = [server(ip=f"45.32.10.{i}") for i in range(20, 60)]
        vpn_providers.enrich_locations(servers, network=True, max_lookups=5, cache=self.cache)
        self.assertEqual([len(c) for c in self.calls], [5])

    def test_country_cities_ranks_by_relay_count(self):
        rows = [server(city="Osaka"), server(city="Tokyo"), server(city="tokyo"), server()]
        self.assertEqual(vpn_providers.country_cities(rows), ["Tokyo", "Osaka"])
        self.assertEqual(vpn_providers.country_cities(rows, limit=1), ["Tokyo"])

    def test_list_all_countries_and_provider_summary_list_cities(self):
        rows = [
            server("riseup", "45.33.20.5", city="Seattle", cc="US"),
            server("coopvpn", "45.33.20.6", city="Miami", cc="US"),
            server("riseup", "45.33.20.8", city="Seattle", cc="US"),
            server(ip="45.32.10.10", city="Tokyo"),
        ]
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=(rows, {})):
            countries, _ = vpn_providers.list_all_countries(probes={})
        by_code = {c["code"]: c for c in countries}
        self.assertEqual(by_code["US"]["cities"], ["Seattle", "Miami"])
        self.assertEqual(by_code["JP"]["cities"], ["Tokyo"])
        details = {d["id"]: d for d in by_code["US"]["provider_details"]}
        self.assertEqual(details["riseup"]["cities"], ["Seattle"])
        self.assertEqual(details["coopvpn"]["cities"], ["Miami"])

    def test_list_all_countries_can_warm_the_cache_in_background(self):
        rows = [server(ip="45.32.10.10")]
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=(rows, {})), \
                mock.patch.object(vpn_providers, "warm_locations") as warm:
            vpn_providers.list_all_countries(probes={}, warm_locations_async=True)
            warm.assert_called_once_with(rows)
            warm.reset_mock()
            vpn_providers.list_all_countries(probes={})
            warm.assert_not_called()

    def test_fetch_all_servers_applies_cached_cities_without_network(self):
        self.cache.lookup(["45.32.10.10"])
        calls_before = len(self.calls)
        prov = mock.Mock(id="vpngate")
        prov.fetch_servers.return_value = [server(ip="45.32.10.10")]
        with mock.patch.object(vpn_providers, "_selected_providers", return_value=[prov]), \
                mock.patch.object(geo, "LOCATION_CACHE", self.cache):
            rows, _ = vpn_providers.fetch_all_servers(country="JP", provider="vpngate")
        self.assertEqual(rows[0].location, "Tokyo")
        self.assertEqual(len(self.calls), calls_before)


class TestGatewayLocations(unittest.TestCase):
    def test_connect_status_and_history_report_exit_and_relay_places(self):
        exit_geo = geo.GeoInfo(ip="45.33.20.10", country="United States", country_code="US",
                               city="Seattle", region="Washington")
        relay = server("riseup", "45.33.20.10", city="Seattle", cc="US")
        with tempfile.TemporaryDirectory() as tmp:
            gw, _runner = make_gateway(tmp, geo_lookup=lambda **kw: exit_geo)
            gw.bootstrap()
            with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([relay], {})), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                res = gw.connect(country="US", timeout=5.0)
                self.assertTrue(res["running"])
                self.assertEqual((res["city"], res["region"]), ("Seattle", "Washington"))
                self.assertEqual(res["location"], "Seattle, Washington")
                self.assertEqual(res["location_source"], "egress")
                self.assertEqual(res["server_city"], "Seattle")
                self.assertEqual(res["server_location"], "Seattle")
                hist = gw.history()
            live = hist["sessions"][0]
            self.assertEqual((live["city"], live["region"], live["location"]),
                             ("Seattle", "Washington", "Seattle, Washington"))

            with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                down = gw.disconnect()
            self.assertEqual((down["city"], down["region"], down["location"], down["server_city"]), ("", "", "", ""))

    def test_connecting_status_names_the_relay_before_egress_is_known(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            with gw._lock:
                gw._state.update({"connecting": True, "server_city": "Amsterdam",
                                  "server_region": "North Holland", "city": "stale"})
            st = gw.status()
        self.assertTrue(st["connecting"])
        self.assertEqual(st["city"], "")  # no verified exit yet
        self.assertEqual(st["server_location"], "Amsterdam, North Holland")
        self.assertEqual((st["location"], st["location_source"]), ("Amsterdam, North Holland", "server"))

    def test_connect_status_detail_names_relay_city(self):
        relay = server("riseup", "45.33.20.10", city="Seattle", region="Washington", cc="US")
        seen = []
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            real_runner = runner.__call__

            def spy(argv, **kw):
                if str(argv[0]).endswith("openvpn"):
                    seen.append(gw._state["status_detail"])
                return real_runner(argv, **kw)

            gw._runner = spy
            with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([relay], {})), \
                    mock.patch.object(linux_gateway, "_pid_alive", return_value=True):
                gw.connect(country="US", timeout=5.0)
        self.assertTrue(seen)
        self.assertIn("RiseupVPN in Seattle, Washington", seen[0])

    def test_server_and_country_payloads_carry_cities(self):
        rows = [
            server("riseup", "45.33.20.5", city="Seattle", region="Washington", cc="US"),
            server(ip="45.33.20.9", cc="US"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=(rows, {})):
                listing = gw.list_servers(country="US", limit=5)
                countries = gw.list_countries()
        self.assertEqual(listing["cities"], ["Seattle"])
        located = [s for s in listing["servers"] if s["city"]]
        self.assertEqual(located[0]["location"], "Seattle, Washington")
        self.assertIn("region", listing["servers"][0])
        self.assertEqual(countries["countries"][0]["cities"], ["Seattle"])

    def test_history_store_keeps_location(self):
        with tempfile.TemporaryDirectory() as tmp:
            hist = gateway_store.HistoryStore(Path(tmp) / "h.json")
            hist.start(country="KH", provider="vpngate", server="1.2.3.4", city="Phnom Penh", region="Phnom Penh")
            rec = hist.end("disconnect")
        self.assertEqual(rec["location"], "Phnom Penh")


class TestBackendLocations(unittest.TestCase):
    def _backend(self, tmp, **kw):
        kw.setdefault("geo_lookup", lambda **_: geo.GeoInfo(ip="45.33.20.1", country="Japan", country_code="JP"))
        return vpn_backend.VpnBackend(state_dir=tmp, country="JP", **kw)

    def test_status_reports_relay_and_exit_places(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._backend(tmp)
            backend.pid_file.write_text("4242\n")
            backend.write_state({
                "pid": 4242, "server": "45.32.10.10", "target_country": "JP",
                "server_city": "Osaka", "server_region": "Osaka",
                "ip": "45.33.20.1", "country": "Japan", "country_code": "JP",
                "city": "Tokyo", "region": "Tokyo", "egress": vpn_backend.EGRESS_US,
            })
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True), \
                    mock.patch.object(vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"):
                st = backend.status(check_egress=False)
        self.assertEqual((st["city"], st["region"]), ("Tokyo", "Tokyo"))
        self.assertEqual(st["server_location"], "Osaka")
        self.assertEqual((st["location"], st["location_source"]), ("Tokyo", "egress"))

    def test_stopped_status_has_no_place(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._backend(tmp)
            backend.write_state({"server_city": "Osaka", "city": "Tokyo"})
            st = backend.status(check_egress=False)
        self.assertEqual((st["server_city"], st["location"]), ("", ""))

    def test_verify_egress_names_city_from_cache_when_probe_has_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            fetch, _ = batch_rows({"45.33.20.1": ("Tokyo", "Tokyo", "JP")})
            cache = geo.IpLocationCache(Path(tmp) / "loc.json", fetcher=fetch, remote=True)
            cache.lookup(["45.33.20.1"])
            backend = self._backend(tmp, egress_probe=lambda: geo.GeoInfo(ip="45.33.20.1", country_code="JP"))
            with mock.patch.object(geo, "LOCATION_CACHE", cache):
                verdict = backend._verify_egress(target_country="JP")
        self.assertEqual(verdict["egress"], vpn_backend.EGRESS_US)
        self.assertEqual((verdict["city"], verdict["region"]), ("Tokyo", "Tokyo"))

    def test_session_log_records_place(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = session_log.SessionLog(tmp)
            log.open(country="US", provider="riseup", city="Seattle", region="Washington")
            entry = log.current()
        self.assertEqual((entry["city"], entry["region"]), ("Seattle", "Washington"))

    def test_location_fields_fall_back_to_relay(self):
        self.assertEqual(
            vpn_backend.location_fields({"running": True, "server_city": "Frankfurt", "server_region": "Hesse"}),
            {"server_location": "Frankfurt, Hesse", "location": "Frankfurt, Hesse", "location_source": "server"},
        )


class TestCliLocations(unittest.TestCase):
    STATUS = {
        "running": True, "pid": 7, "target_country": "US", "provider": "riseup",
        "provider_name": "RiseupVPN", "server": "45.33.20.5", "ip": "45.33.20.5",
        "country": "United States", "country_code": "US", "city": "Seattle", "region": "Washington",
        "server_city": "Seattle", "server_region": "", "egress": vpn_backend.EGRESS_US,
        "profile": "/tmp/p", "log_file": "/tmp/l",
    }

    def test_status_payload_includes_city_region_and_location(self):
        payload = cli._vpn_status_payload(self.STATUS, "US")
        self.assertEqual((payload["city"], payload["region"]), ("Seattle", "Washington"))
        self.assertEqual(payload["location"], "Seattle, Washington")
        self.assertEqual(payload["location_source"], "egress")
        self.assertEqual(payload["server_location"], "Seattle")
        stopped = cli._vpn_status_payload({**self.STATUS, "running": False}, "US")
        self.assertEqual((stopped["city"], stopped["location"]), ("", "Seattle"))

    def test_status_and_start_text_show_location_and_relay(self):
        backend = mock.Mock()
        backend.status.return_value = dict(self.STATUS)
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["vpn", "status"]), 0)
        text = out.getvalue()
        self.assertIn("Relay       : RiseupVPN · Seattle", text)
        self.assertIn("Location    : Seattle, Washington, United States", text)

        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli._report_vpn({**self.STATUS, "servers": []}), 0)
        self.assertIn("Location   : Seattle, Washington, United States", out.getvalue())
        self.assertIn("(Seattle, Washington, United States)", out.getvalue())

    def test_location_line_marks_relay_fallback(self):
        line = cli._location_line({"server_city": "Frankfurt", "server_region": "Hesse"}, "Germany")
        self.assertEqual(line, "Frankfurt, Hesse, Germany (relay)")

    def test_vpn_list_table_and_json_show_city(self):
        rows = [server("riseup", "45.33.20.5", city="Seattle", region="Washington", cc="US"), server(ip="45.33.20.9", cc="US")]
        backend = mock.Mock()
        backend.list_servers.return_value = rows
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["vpn", "list", "--provider", "riseup"]), 0)
        self.assertIn("City / area", out.getvalue())
        self.assertIn("Seattle, Washington", out.getvalue())

        with mock.patch.object(cli, "fetch_all_servers", return_value=(rows, {})), \
                mock.patch.object(cli, "enrich_locations") as enrich:
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["vpn", "list", "--country", "US", "--json"]), 0)
        enrich.assert_called_once_with(rows, network=True)
        data = json.loads(out.getvalue())
        self.assertEqual(data["servers"][0]["location"], "Seattle, Washington")

    def test_vpn_countries_table_lists_cities(self):
        rows = [{"code": "US", "name": "United States", "region": "Americas", "servers": 3,
                 "cities": ["Seattle", "Miami", "Dallas", "Chicago"]}]
        with mock.patch.object(cli, "list_all_countries", return_value=(rows, {})):
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["vpn", "countries", "--provider", "all"]), 0)
        self.assertIn("Seattle, Miami, Dallas +1", out.getvalue())

    def test_vpn_history_shows_location(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = session_log.SessionLog(tmp)
            log.open(country="KH", provider="vpngate", city="Phnom Penh", region="Phnom Penh")
            args = argparse.Namespace(clear=False, json=False, limit=None, state_dir=tmp)
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(vpn_ext._cmd_history(args), 0)
        self.assertIn("LOCATION", out.getvalue())
        self.assertIn("Phnom Penh", out.getvalue())


def _find_node() -> str:
    found = shutil.which("node")
    if found:
        return found
    candidates = sorted(glob.glob(os.path.expanduser("~/.nvm/versions/node/*/bin/node")))
    return candidates[-1] if candidates else ""


NODE = _find_node()


@unittest.skipUnless(NODE, "node not installed")
class TestPlacesJs(unittest.TestCase):
    def run_node(self, script: str):
        proc = subprocess.run([NODE, "-e", script, str(PLACES_JS)], capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_helpers(self):
        out = self.run_node(
            "const P = require(process.argv[1]);"
            "process.stdout.write(JSON.stringify({"
            " fmt: P.formatPlace('Singapore', 'singapore', '', 'Singapore'),"
            " exit: P.statusPlace({running: true, city: 'Seattle', region: 'Washington', server_city: 'X'}),"
            " relay: P.statusPlace({running: false, connecting: true, server_location: 'Amsterdam, North Holland'}),"
            " idle: P.statusPlace({running: false, server_city: 'Old'}),"
            " row: P.serverPlace({city: 'Tokyo', region: 'Tokyo'}),"
            " cities: P.citiesSummary(['Tokyo', 'Osaka', 'Sapporo', 'Fukuoka'], 3),"
            " none: P.citiesSummary([])"
            "}));"
        )
        self.assertEqual(out["fmt"], "Singapore")
        self.assertEqual(out["exit"], {"text": "Seattle, Washington", "source": "egress"})
        self.assertEqual(out["relay"], {"text": "Amsterdam, North Holland", "source": "server"})
        self.assertEqual(out["idle"], {"text": "", "source": ""})
        self.assertEqual(out["row"], "Tokyo")
        self.assertEqual(out["cities"], "Tokyo, Osaka, Sapporo +1")
        self.assertEqual(out["none"], "")


class TestPwaWiring(unittest.TestCase):
    def test_places_script_is_loaded_cached_and_used(self):
        root = PLACES_JS.parent.parent
        index = (root / "index.html").read_text(encoding="utf-8")
        self.assertLess(index.index("/static/places.js"), index.index("/app.js"))
        self.assertIn('id="activeLocation"', index)
        self.assertIn('"/static/places.js"', (root / "static" / "sw.js").read_text(encoding="utf-8"))
        app = (root / "app.js").read_text(encoding="utf-8")
        for needle in ("P.statusPlace", "P.citiesSummary(c.cities", "P.serverPlace(s)", "c.cities || []"):
            self.assertIn(needle, app)
        self.assertIn("A.places", (root / "static" / "sheets.js").read_text(encoding="utf-8"))
        i18n = (root / "static" / "i18n.js").read_text(encoding="utf-8")
        for key in ("place.exit", "place.relay", "place.exitIn", "place.relayIn", "place.cities"):
            self.assertEqual(i18n.count(f'"{key}"'), 4, key)  # en, es, km, zh


if __name__ == "__main__":
    unittest.main()
