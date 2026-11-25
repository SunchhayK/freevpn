"""Offline unit tests for multi-provider OpenVPN support, sanitization, and JSON CLI."""

from __future__ import annotations

import base64
import io
import json
import os
import socket
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from us_proxy import COUNTRY_REGIONS, SUPPORTED_COUNTRIES, country_region
from us_proxy import cli, geo, vpn_backend, vpn_providers, vpngate


SAMPLE_CA = "-----BEGIN CERTIFICATE-----\nCA-DATA\n-----END CERTIFICATE-----"
SAMPLE_CERT = "-----BEGIN CERTIFICATE-----\nCERT-DATA\n-----END CERTIFICATE-----"
SAMPLE_KEY = "-----BEGIN RSA PRIVATE KEY-----\nKEY-DATA\n-----END RSA PRIVATE KEY-----"
SAMPLE_PKCS8_KEY = "-----BEGIN PRIVATE KEY-----\nPKCS8-DATA\n-----END PRIVATE KEY-----"


def _sample_ovpn(
    ip: str = "1.2.3.4",
    port: int = 1194,
    proto: str = "udp",
    ca: str = SAMPLE_CA,
    cert: str = SAMPLE_CERT,
    key: str = SAMPLE_KEY,
    extra: str = "",
) -> str:
    return (
        "client\n"
        "dev tun\n"
        f"proto {proto}\n"
        f"remote {ip} {port}\n"
        f"{extra}\n"
        f"<ca>\n{ca}\n</ca>\n"
        f"<cert>\n{cert}\n</cert>\n"
        f"<key>\n{key}\n</key>\n"
    )


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


class FakeRunner:
    def __init__(self, on_run=None) -> None:
        self.calls = []
        self.on_run = on_run

    def __call__(self, commands):
        self.calls.append(commands)
        if self.on_run is not None:
            self.on_run(commands)
        return SimpleNamespace(returncode=0, stdout="", stderr="")


class TestGeoRegionsAndCountries(unittest.TestCase):
    def test_new_provider_countries_are_supported_and_aliased(self):
        for code in (
            "PL", "ES", "IT", "MX", "MY", "NO", "HR", "HU", "CZ", "UA",
            "RU", "AE", "CL", "CO", "PE", "IR", "VE", "GD",
        ):
            self.assertIn(code, SUPPORTED_COUNTRIES)
            self.assertEqual(geo.normalize_country(code.lower()), code)
            self.assertEqual(geo.normalize_country(SUPPORTED_COUNTRIES[code]), code)

        self.assertEqual(geo.normalize_country("czech republic"), "CZ")
        self.assertEqual(geo.normalize_country("russian federation"), "RU")
        self.assertEqual(geo.normalize_country("uae"), "AE")

    def test_country_region_mapping(self):
        self.assertEqual(country_region("US"), "Americas")
        self.assertEqual(country_region("MX"), "Americas")
        self.assertEqual(country_region("Germany"), "Europe")
        self.assertEqual(country_region("PL"), "Europe")
        self.assertEqual(country_region("JP"), "Asia-Pacific")
        self.assertEqual(country_region("MY"), "Asia-Pacific")
        self.assertEqual(country_region("AE"), "Middle East & Africa")
        self.assertEqual(country_region("IR"), "Middle East & Africa")
        self.assertEqual(country_region("ZZ"), "Other")
        self.assertEqual(country_region(""), "Other")
        self.assertIn("US", COUNTRY_REGIONS)


class TestVpnGateAndMirrorProviders(unittest.TestCase):
    def test_vpngate_provider_parses_csv_and_caches(self):
        ovpn = _sample_ovpn(ip="10.1.1.1", port=443, proto="tcp")
        csv_payload = (
            "*vpn_servers\n"
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,"
            "NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,"
            "Message,OpenVPN_ConfigData_Base64\n"
            f"vpn-us,10.1.1.1,5000,12,80000000,United States,US,10,999,100,1000,2wk,op,,{_b64(ovpn)}\n"
            f"vpn-jp,10.2.2.2,2000,25,16000000,Japan,JP,5,500,50,500,2wk,op,,{_b64(ovpn)}\n"
        )
        calls = []

        def fetcher(url, timeout):
            calls.append(url)
            if len(calls) > 1:
                raise OSError("network offline")
            return csv_payload

        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.VpnGateProvider(cache_dir=tmp, fetcher=fetcher)
            servers = prov.fetch_servers(country="US")
            self.assertEqual(len(servers), 1)
            srv = servers[0]
            self.assertEqual(srv.provider, "vpngate")
            self.assertEqual(srv.ip, "10.1.1.1")
            self.assertEqual(srv.port, 443)
            self.assertEqual(srv.proto, "tcp")
            self.assertEqual(srv.username, "vpn")
            self.assertEqual(srv.password, "vpn")
            self.assertEqual(srv.speed_mbps, 10.0)
            self.assertTrue(srv.mergeable)
            self.assertTrue(srv.resolve_config())

            # Fresh cache hit avoids network call
            cached = prov.fetch_servers(country="JP", use_cache=True)
            self.assertEqual(len(cached), 1)
            self.assertEqual(cached[0].country_code, "JP")
            self.assertEqual(len(calls), 1)

    def test_vpngate_mirror_provider_lazy_config_and_cache(self):
        pool_payload = json.dumps(
            {
                "servers": [
                    {
                        "id": "v1:hist",
                        "hostname": "de-hist",
                        "ip": "20.0.0.1",
                        "country_code": "DE",
                        "country_name": "Germany",
                        "score": 9000,
                        "ping_ms": 15,
                        "speed_bps": 40_000_000,
                        "num_vpn_sessions": 2,
                        "present_in_latest_source": False,
                        "tcp_probe": {
                            "status": "reachable",
                            "connected_endpoint": {"ip": "20.0.0.1", "port": 1330},
                        },
                        "config": {"path": "pool/configs/hist.json"},
                    },
                    {
                        "id": "v1:live",
                        "hostname": "de-live",
                        "ip": "20.0.0.2",
                        "country_code": "DE",
                        "country_name": "Germany",
                        "score": 100,
                        "ping_ms": 30,
                        "speed_bps": 16_000_000,
                        "num_vpn_sessions": 4,
                        "present_in_latest_source": True,
                        "probe_targets": [{"ip": "20.0.0.2", "port": 1195}],
                        "config": {"path": "pool/configs/live.json"},
                    },
                    {
                        "id": "v1:dead",
                        "hostname": "de-dead",
                        "ip": "20.0.0.3",
                        "country_code": "DE",
                        "present_in_latest_source": False,
                        "tcp_probe": {"status": "unreachable"},
                        "config": {"path": "pool/configs/dead.json"},
                    },
                ]
            }
        )
        cfg_ovpn = _sample_ovpn(ip="20.0.0.2", port=1195, proto="tcp")
        fetched_urls = []

        def fetcher(url, timeout):
            fetched_urls.append(url)
            if url == vpngate.VPNGATE_MIRROR_POOL_URL:
                return pool_payload
            if url.endswith("pool/configs/live.json"):
                return json.dumps({"openvpn_config_base64": _b64(cfg_ovpn)})
            raise AssertionError(f"Unexpected URL: {url}")

        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.VpnGateMirrorProvider(cache_dir=tmp, fetcher=fetcher)
            servers = prov.fetch_servers(country="DE")
            # Must NOT fetch per-server config JSONs during list/countries!
            self.assertEqual(fetched_urls, [vpngate.VPNGATE_MIRROR_POOL_URL])
            self.assertEqual([s.hostname for s in servers], ["de-live", "de-hist"])
            self.assertEqual(servers[0].config_ovpn, "")
            self.assertEqual(servers[0].port, 1195)
            self.assertEqual(servers[0].proto, "tcp")
            self.assertEqual(servers[1].port, 1330)

            # Lazy resolve fetches only the requested server's config JSON
            resolved = servers[0].resolve_config()
            self.assertIn("<ca>", resolved)
            self.assertEqual(len(fetched_urls), 2)
            self.assertTrue(fetched_urls[1].endswith("pool/configs/live.json"))

            # Stale cache fallback when pool URL fails
            cache_file = Path(tmp) / "vpngate_mirror.json"
            old_ts = time.time() - (vpn_providers.MIRROR_CACHE_TTL + 60)
            os.utime(cache_file, (old_ts, old_ts))

            def failing_fetcher(url, timeout):
                raise OSError("github unreachable")

            prov_offline = vpn_providers.VpnGateMirrorProvider(
                cache_dir=tmp, fetcher=failing_fetcher
            )
            stale_servers = prov_offline.fetch_servers(country="DE", use_cache=True)
            self.assertEqual([s.hostname for s in stale_servers], ["de-live", "de-hist"])


class TestRiseupAndCoopVpnProviders(unittest.TestCase):
    def test_riseup_provider_lazy_cert_cache_and_ovpn27_directives(self):
        eip_payload = json.dumps(
            {
                "locations": {
                    "Amsterdam": {"country_code": "NL", "name": "Amsterdam"},
                    "Seattle": {"country_code": "US", "name": "Seattle"},
                },
                "openvpn_configuration": {
                    "auth": "SHA512",
                    "cipher": "AES-256-GCM",
                    "data-ciphers": "AES-256-GCM",
                    "key-direction": "1",
                    "tls-cipher": "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384",
                    "tls-version-min": "1.2",
                },
                "gateways": [
                    {
                        "host": "vpn01-ams.riseup.net",
                        "ip_address": "51.15.1.1",
                        "location": "Amsterdam",
                        "capabilities": {
                            "transport": [
                                {
                                    "type": "openvpn",
                                    "ports": ["53", "80", "1194"],
                                    "protocols": ["tcp", "udp"],
                                }
                            ]
                        },
                    },
                    {
                        "host": "vpn01-sea.riseup.net",
                        "ip_address": "198.252.153.1",
                        "location": "Seattle",
                        "capabilities": {
                            "transport": [
                                {
                                    "type": "openvpn",
                                    "ports": ["80", "1194"],
                                    "protocols": ["tcp"],
                                }
                            ]
                        },
                    },
                ],
            }
        )
        calls = []

        def fetcher(url, timeout):
            calls.append(url)
            if url == vpn_providers.RISEUP_EIP_URL:
                return eip_payload
            if url == vpn_providers.RISEUP_CERT_URL:
                return f"{SAMPLE_KEY}\n{SAMPLE_CERT}\n"
            if url == vpn_providers.RISEUP_CA_URL:
                return f"{SAMPLE_CA}\n"
            raise AssertionError(f"Unexpected URL: {url}")

        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.RiseupProvider(cache_dir=tmp, fetcher=fetcher)
            servers = prov.fetch_servers()
            self.assertEqual(calls, [vpn_providers.RISEUP_EIP_URL])
            self.assertEqual(len(servers), 2)
            nl = next(s for s in servers if s.country_code == "NL")
            self.assertEqual(nl.port, 1194)
            self.assertEqual(nl.proto, "udp")
            self.assertEqual(nl.city, "Amsterdam")
            self.assertEqual(nl.username, "")
            self.assertEqual(nl.password, "")
            self.assertTrue(nl.mergeable)

            us = next(s for s in servers if s.country_code == "US")
            self.assertEqual((us.port, us.proto), (1194, "tcp"))

            # Lazy cert fetch on resolve_config()
            cfg = nl.resolve_config()
            self.assertIn(vpn_providers.RISEUP_CERT_URL, calls)
            self.assertIn(vpn_providers.RISEUP_CA_URL, calls)
            self.assertIn("remote 51.15.1.1 1194 udp", cfg)
            self.assertIn("remote-cert-tls server", cfg)
            self.assertIn("data-ciphers AES-256-GCM", cfg)
            self.assertIn("auth SHA512", cfg)
            self.assertNotIn("key-direction", cfg)
            self.assertNotIn("auth-user-pass", cfg)

            creds_file = Path(tmp) / "riseup_creds.json"
            self.assertTrue(creds_file.exists())
            self.assertEqual(creds_file.stat().st_mode & 0o777, 0o600)

            # Second resolve uses cached creds (no extra HTTP calls)
            before = len(calls)
            us.resolve_config()
            self.assertEqual(len(calls), before)

    def test_coopvpn_provider_dedup_preference_and_lazy_cert(self):
        svc_payload = json.dumps(
            {
                "locations": {
                    "nuremberg": {"country_code": "DE", "display_name": "Nuremberg"},
                    "warsaw": {"country_code": "PL", "display_name": "Warsaw"},
                },
                "openvpn_configuration": {
                    "auth": "SHA512",
                    "cipher": "AES-256-GCM",
                    "data-ciphers": "AES-256-GCM",
                    "key-direction": "1",
                    "tls-cipher": "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384",
                    "tls-version-min": "1.2",
                },
            }
        )
        gw_payload = json.dumps(
            [
                {
                    "type": "openvpn",
                    "healthy": True,
                    "overloaded": False,
                    "location": "nuremberg",
                    "ip_addr": "116.202.185.9",
                    "host": "116.202.185.9",
                    "port": 8081,
                    "transport": "udp",
                    "load": 0,
                },
                {
                    "type": "openvpn",
                    "healthy": True,
                    "overloaded": False,
                    "location": "nuremberg",
                    "ip_addr": "116.202.185.9",
                    "host": "116.202.185.9",
                    "port": 1194,
                    "transport": "udp",
                    "load": 0,
                },
                {
                    "type": "openvpn",
                    "healthy": True,
                    "overloaded": False,
                    "location": "nuremberg",
                    "ip_addr": "116.202.185.9",
                    "host": "116.202.185.9",
                    "port": 1194,
                    "transport": "udp",
                    "load": 5,
                },
                {
                    "type": "openvpn",
                    "healthy": False,
                    "overloaded": False,
                    "location": "warsaw",
                    "ip_addr": "5.5.5.5",
                    "port": 1194,
                    "transport": "udp",
                },
                {
                    "type": "openvpn",
                    "healthy": True,
                    "overloaded": True,
                    "location": "warsaw",
                    "ip_addr": "5.5.5.6",
                    "port": 1194,
                    "transport": "udp",
                },
            ]
        )
        cert_payload = (
            f"<key>\n{SAMPLE_PKCS8_KEY}\n</key>\n"
            f"<cert>\n{SAMPLE_CERT}\n</cert>\n"
            f"<ca>\n{SAMPLE_CA}\n</ca>\n"
        )
        calls = []

        def fetcher(url, timeout):
            calls.append(url)
            if url == vpn_providers.COOPVPN_SERVICE_URL:
                return svc_payload
            if url == vpn_providers.COOPVPN_GATEWAYS_URL:
                return gw_payload
            if url == vpn_providers.COOPVPN_CERT_URL:
                return cert_payload
            raise AssertionError(f"Unexpected URL: {url}")

        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.CoopVpnProvider(cache_dir=tmp, fetcher=fetcher)
            servers = prov.fetch_servers()
            # Unhealthy & overloaded skipped, duplicate (ip, 1194, udp) deduped, 1194/udp ranked first
            self.assertEqual(len(servers), 2)
            self.assertEqual(servers[0].port, 1194)
            self.assertEqual(servers[0].proto, "udp")
            self.assertEqual(servers[1].port, 8081)
            self.assertNotIn(vpn_providers.COOPVPN_CERT_URL, calls)

            cfg = servers[0].resolve_config()
            self.assertIn(vpn_providers.COOPVPN_CERT_URL, calls)
            self.assertIn("remote-cert-tls server", cfg)
            self.assertIn("<ca>", cfg)
            self.assertIn("<cert>", cfg)
            self.assertIn("<key>", cfg)
            self.assertNotIn("key-direction", cfg)
            self.assertNotIn("auth-user-pass", cfg)
            creds_file = Path(tmp) / "coopvpn_creds.json"
            self.assertEqual(creds_file.stat().st_mode & 0o777, 0o600)


class TestProviderRegistryAndFaultIsolation(unittest.TestCase):
    def test_fault_isolation_and_country_aggregation(self):
        good_server = vpn_providers.VpnServer(
            id="riseup:r1:1194:udp",
            provider="riseup",
            provider_name="RiseupVPN",
            hostname="r1.riseup.net",
            ip="51.15.1.1",
            port=1194,
            proto="udp",
            country_code="NL",
            country_name="Netherlands",
            city="Amsterdam",
            ping_ms=22,
            speed_mbps=45.5,
        )
        other_server = vpn_providers.VpnServer(
            id="coopvpn:c1:1194:udp",
            provider="coopvpn",
            provider_name="CoopVPN",
            hostname="185.1.1.1",
            ip="185.1.1.1",
            port=1194,
            proto="udp",
            country_code="NL",
            country_name="Netherlands",
            city="Amsterdam",
            ping_ms=0,
            speed_mbps=0.0,
        )

        p1 = mock.Mock(spec=vpn_providers.VpnProvider)
        p1.id = "riseup"
        p1.name = "RiseupVPN"
        p1.description = "Riseup"
        p1.requires_auth = False
        p1.fetch_servers.return_value = [good_server]

        p2 = mock.Mock(spec=vpn_providers.VpnProvider)
        p2.id = "coopvpn"
        p2.name = "CoopVPN"
        p2.description = "Coop"
        p2.requires_auth = False
        p2.fetch_servers.return_value = [other_server]

        p3 = mock.Mock(spec=vpn_providers.VpnProvider)
        p3.id = "vpngate"
        p3.name = "VPNGate"
        p3.description = "VG"
        p3.requires_auth = False
        p3.fetch_servers.side_effect = vpn_providers.VpnProviderError("timeout")

        fake_registry = {"riseup": p1, "coopvpn": p2, "vpngate": p3}
        with mock.patch.dict(vpn_providers.PROVIDERS, fake_registry, clear=True):
            servers, errors = vpn_providers.fetch_all_servers(country="NL")
            self.assertEqual(len(servers), 2)
            self.assertEqual(errors, {"vpngate": "timeout"})

            countries, c_errors = vpn_providers.list_all_countries()
            self.assertEqual(c_errors, {"vpngate": "timeout"})
            self.assertEqual(len(countries), 1)
            nl = countries[0]
            self.assertEqual(nl["code"], "NL")
            self.assertEqual(nl["region"], "Europe")
            self.assertEqual(nl["servers"], 2)
            self.assertEqual(nl["providers"], ["riseup", "coopvpn"])
            self.assertEqual(nl["best_ping_ms"], 22)
            self.assertEqual(nl["best_speed_mbps"], 45.5)

            provs = vpn_providers.list_providers()
            by_id = {r["id"]: r for r in provs}
            self.assertTrue(by_id["riseup"]["available"])
            self.assertFalse(by_id["vpngate"]["available"])
            self.assertEqual(by_id["vpngate"]["error"], "timeout")

        with self.assertRaises(vpn_providers.VpnProviderError):
            vpn_providers.get_provider("does-not-exist")


class TestSanitizerAndBackendMultiProvider(unittest.TestCase):
    def test_sanitize_ovpn_config_strips_all_dangerous_directives(self):
        malicious = (
            "client\n"
            "dev tun\n"
            "script-security 2\n"
            "up /tmp/evil.sh\n"
            "down /tmp/evil.sh\n"
            "route-up /tmp/evil.sh\n"
            "route-pre-down /tmp/evil.sh\n"
            "ipchange /tmp/evil.sh\n"
            "client-connect /tmp/evil.sh\n"
            "client-disconnect /tmp/evil.sh\n"
            "learn-address /tmp/evil.sh\n"
            "auth-user-pass-verify /tmp/evil.sh via-env\n"
            "tls-verify /tmp/evil.sh\n"
            "plugin /tmp/evil.so\n"
            "setenv FOO bar\n"
            "setenv-safe BAZ qux\n"
            "management 127.0.0.1 9999\n"
            "management-client\n"
            "daemon\n"
            "log /tmp/evil.log\n"
            "log-append /tmp/evil.log\n"
            "writepid /tmp/evil.pid\n"
            "status /tmp/evil.status\n"
            "cd /tmp\n"
            "chroot /tmp\n"
            "user nobody\n"
            "group nobody\n"
            "dhcp-option DNS 8.8.8.8\n"
            "dns server 0 address 8.8.8.8\n"
            "auth-user-pass /tmp/creds\n"
            "<auth-user-pass>\nfoo\nbar\n</auth-user-pass>\n"
            "<up>\n#!/bin/sh\nid\n</up>\n"
            "key-direction 1\n"
            "cipher AES-256-GCM\n"
            "data-ciphers AES-256-GCM\n"
            "auth SHA512\n"
            "remote-cert-tls server\n"
            f"<ca>\n{SAMPLE_CA}\n</ca>\n"
            f"<cert>\n{SAMPLE_CERT}\n</cert>\n"
            f"<key>\n{SAMPLE_KEY}\n</key>\n"
        )
        sanitized = vpn_backend.sanitize_ovpn_config(malicious)
        for bad in (
            "script-security", "up ", "down ", "route-up", "route-pre-down",
            "ipchange", "client-connect", "client-disconnect", "learn-address",
            "auth-user-pass-verify", "tls-verify", "plugin ", "setenv", "management",
            "daemon", "log ", "log-append", "writepid", "status ", "cd ", "chroot",
            "user ", "group ", "dhcp-option", "dns server", "auth-user-pass",
            "/tmp/evil", "key-direction",
        ):
            self.assertNotIn(bad, sanitized, f"Dangerous token survived: {bad}")
        for good in ("cipher AES-256-GCM", "data-ciphers AES-256-GCM", "auth SHA512", "remote-cert-tls server"):
            self.assertIn(good, sanitized)

        # key-direction IS kept when <tls-auth> is present
        with_tls_auth = (
            "key-direction 1\n"
            "<tls-auth>\nTLS-AUTH-DATA\n</tls-auth>\n"
            f"<ca>\n{SAMPLE_CA}\n</ca>\n"
        )
        kept = vpn_backend.sanitize_ovpn_config(with_tls_auth)
        self.assertIn("key-direction 1", kept)
        self.assertIn("<tls-auth>", kept)

    def test_cert_only_profile_and_launch_commands(self):
        cfg = (
            "client\ndev tun\nremote 51.15.1.1 1194 udp\n"
            "remote-cert-tls server\ndata-ciphers AES-256-GCM\ncipher AES-256-GCM\n"
            "auth SHA512\ntls-cipher TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384\n"
            "tls-version-min 1.2\n"
            f"<ca>\n{SAMPLE_CA}\n</ca>\n<cert>\n{SAMPLE_CERT}\n</cert>\n<key>\n{SAMPLE_KEY}\n</key>\n"
        )
        srv = vpn_providers.VpnServer(
            id="riseup:vpn01:1194:udp",
            provider="riseup",
            provider_name="RiseupVPN",
            hostname="vpn01-ams.riseup.net",
            ip="51.15.1.1",
            port=1194,
            proto="udp",
            country_code="NL",
            country_name="Netherlands",
            city="Amsterdam",
            config_ovpn=cfg,
            username="",
            password="",
            mergeable=True,
        )
        holder = {}
        runner = FakeRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("5555\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=runner,
                geo_lookup=lambda **kw: geo.GeoInfo(
                    ip="51.15.1.1", country="Netherlands", country_code="NL", city="Amsterdam"
                ),
                openvpn="/opt/homebrew/sbin/openvpn",
                country="NL",
                provider="riseup",
            )
            holder["backend"] = backend
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                result = backend.start(servers=[srv], timeout=0.05, poll_interval=0.0)

            profile_text = backend.profile_file.read_text(encoding="utf-8")
            self.assertNotIn("auth-user-pass", profile_text)
            self.assertNotIn("AES-128-CBC", profile_text)
            self.assertNotIn("key-direction", profile_text)
            self.assertIn("data-ciphers AES-256-GCM", profile_text)
            self.assertIn("remote-cert-tls server", profile_text)
            self.assertFalse(backend.credentials_file.exists())

            submit_cmd = runner.calls[0][1]
            self.assertNotIn("--auth-user-pass", submit_cmd)
            self.assertNotIn("--data-ciphers-fallback", submit_cmd)
            self.assertEqual(result["provider"], "riseup")
            self.assertEqual(result["provider_name"], "RiseupVPN")
            self.assertEqual(result["hostname"], "vpn01-ams.riseup.net")
            self.assertIsNotNone(result["connected_at"])

    def test_mixed_provider_servers_filter_to_matching_subset(self):
        cfg_a = _sample_ovpn(ip="1.1.1.1")
        cfg_b = _sample_ovpn(ip="2.2.2.2", key="DIFFERENT-KEY")
        s1 = vpn_providers.VpnServer(
            id="riseup:1", provider="riseup", provider_name="RiseupVPN",
            hostname="r1", ip="1.1.1.1", country_code="NL", config_ovpn=cfg_a,
        )
        s2 = vpn_providers.VpnServer(
            id="coopvpn:2", provider="coopvpn", provider_name="CoopVPN",
            hostname="c1", ip="2.2.2.2", country_code="NL", config_ovpn=cfg_b,
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, country="NL")
            text = backend.build_profile([s1, s2], Path(tmp) / "p.ovpn").read_text("utf-8")
            self.assertEqual(len(backend.usable_candidates), 1)
            self.assertIn("remote 1.1.1.1", text)
            self.assertNotIn("remote 2.2.2.2", text)

    def test_build_profile_skips_lazy_resolver_on_non_primary_providers(self):
        resolver_calls = []

        def non_primary_resolver(timeout=15.0):
            resolver_calls.append(timeout)
            return _sample_ovpn(ip="2.2.2.2")

        primary = vpn_providers.VpnServer(
            id="riseup:1", provider="riseup", provider_name="RiseupVPN",
            hostname="r1", ip="1.1.1.1", country_code="US",
            _config_resolver=lambda t: _sample_ovpn(ip="1.1.1.1"),
        )
        mirror = vpn_providers.VpnServer(
            id="vpngate-mirror:2", provider="vpngate-mirror", provider_name="VPNGate Mirror",
            hostname="m1", ip="2.2.2.2", country_code="US",
            _config_resolver=non_primary_resolver,
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, country="US")
            text = backend.build_profile([primary, mirror], Path(tmp) / "p.ovpn").read_text("utf-8")
        self.assertEqual(resolver_calls, [])
        self.assertEqual(len(backend.usable_candidates), 1)
        self.assertIn("remote 1.1.1.1", text)
        self.assertNotIn("remote 2.2.2.2", text)

    def test_status_no_egress_preserves_archived_egress_when_pid_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(state_dir=tmp, runner=FakeRunner())
            backend.pid_file.write_text("4242\n", encoding="utf-8")
            backend.write_state(
                {
                    "pid": 4242,
                    "running": True,
                    "server": "51.15.1.1",
                    "ip": "51.15.1.1",
                    "country": "Netherlands",
                    "country_code": "NL",
                    "city": "Amsterdam",
                    "egress": vpn_backend.EGRESS_US,
                    "target_country": "NL",
                }
            )
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"
                ):
                    matched = backend.status(check_egress=False)
            self.assertEqual(matched["ip"], "51.15.1.1")
            self.assertEqual(matched["city"], "Amsterdam")
            self.assertEqual(matched["country"], "Netherlands")
            self.assertEqual(matched["country_code"], "NL")
            self.assertEqual(matched["egress"], vpn_backend.EGRESS_US)

            # Mismatched archived pid does not copy stale egress fields
            backend.write_state({"pid": 9999, "ip": "9.9.9.9", "egress": vpn_backend.EGRESS_US})
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"
                ):
                    mismatched = backend.status(check_egress=False)
            self.assertEqual(mismatched["ip"], "")
            self.assertEqual(mismatched["egress"], vpn_backend.EGRESS_DOWN)

    def test_relay_ips_resolves_hostnames_to_ipv4_offline_safe(self):
        backend = vpn_backend.VpnBackend(runner=FakeRunner())
        with mock.patch.object(
            vpn_backend.socket,
            "getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("51.15.9.9", 0))],
        ) as gai:
            ips = backend._relay_ips(
                {"servers": [{"ip": "vpn.riseup.net"}, {"ip": "1.2.3.4"}]}
            )
        self.assertEqual(ips, ["51.15.9.9", "1.2.3.4"])
        gai.assert_called_once_with("vpn.riseup.net", None, socket.AF_INET)

        # Offline DNS failure does not raise
        with mock.patch.object(vpn_backend.socket, "getaddrinfo", side_effect=OSError("offline")):
            ips = backend._relay_ips({"servers": [{"ip": "vpn.riseup.net"}, {"ip": "1.2.3.4"}]})
        self.assertEqual(ips, ["1.2.3.4"])

    def test_interface_bytes_parses_netstat_and_handles_offline(self):
        netstat_out = (
            "Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll\n"
            "utun4      1380  <Link#18>                            10    0     123456       20     0     654321     0\n"
            "utun4      1380  10.8.0.1      10.8.0.2               10    -     123456       20     -     654321     -\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            fake_backend = vpn_backend.VpnBackend(state_dir=tmp, runner=FakeRunner())
            self.assertEqual(fake_backend._interface_bytes("utun4"), (0, 0))

            live_runner = FakeRunner()
            with mock.patch.object(vpn_backend, "osascript_runner", live_runner):
                live_backend = vpn_backend.VpnBackend(state_dir=tmp, runner=live_runner)
                with mock.patch.object(vpn_backend.sys, "platform", "darwin"):
                    with mock.patch.object(
                        vpn_backend.subprocess,
                        "run",
                        return_value=SimpleNamespace(returncode=0, stdout=netstat_out),
                    ):
                        self.assertEqual(
                            live_backend._interface_bytes("utun4"), (123456, 654321)
                        )

    def test_start_with_switch_stops_running_tunnel_first(self):
        holder = {}
        runner = FakeRunner(
            on_run=lambda batch: holder["backend"].pid_file.write_text("7777\n")
        )
        with tempfile.TemporaryDirectory() as tmp:
            backend = vpn_backend.VpnBackend(
                state_dir=tmp,
                runner=runner,
                geo_lookup=lambda **kw: geo.GeoInfo(
                    ip="51.15.1.1", country="Netherlands", country_code="NL"
                ),
                openvpn="/opt/homebrew/sbin/openvpn",
                country="NL",
            )
            holder["backend"] = backend
            backend.pid_file.write_text("4242\n")
            backend.write_state({"running": True, "target_country": "US", "server": "1.1.1.1"})
            srv = vpn_providers.VpnServer(
                id="riseup:nl1:1194:udp",
                provider="riseup",
                provider_name="RiseupVPN",
                hostname="nl1",
                ip="51.15.1.1",
                country_code="NL",
                config_ovpn=_sample_ovpn(ip="51.15.1.1"),
            )
            with mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                with mock.patch.object(
                    vpn_backend, "_process_comm", return_value="/opt/homebrew/sbin/openvpn"
                ):
                    with mock.patch.object(backend, "stop", return_value=True) as stop_mock:
                        res = backend.start(
                            servers=[srv], server_id="riseup:nl1:1194:udp", switch=True,
                            timeout=0.05, poll_interval=0.0,
                        )
            stop_mock.assert_called_once()
            self.assertTrue(res["started"])
            self.assertTrue(res["running"])
            self.assertEqual(res["target_country"], "NL")

    def test_speedtest_success_and_failure(self):
        backend = vpn_backend.VpnBackend(runner=FakeRunner())
        fake_resp = mock.MagicMock()
        fake_resp.read.return_value = b"x" * 1_000_000
        fake_resp.__enter__.return_value = fake_resp
        with mock.patch.object(
            geo, "trace_lookup", return_value=geo.GeoInfo(ip="1.2.3.4", country_code="US")
        ):
            with mock.patch.object(vpn_backend.urllib.request, "urlopen", return_value=fake_resp):
                res = backend.speedtest(timeout=5.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["ip"], "1.2.3.4")
        self.assertEqual(res["country_code"], "US")
        self.assertGreater(res["download_mbps"], 0.0)
        self.assertIsNone(res["error"])

        with mock.patch.object(geo, "trace_lookup", side_effect=geo.GeoLookupError("down")):
            err = backend.speedtest(timeout=5.0)
        self.assertFalse(err["ok"])
        self.assertIn("down", err["error"])


class TestVpnJsonCli(unittest.TestCase):
    def test_vpn_providers_json(self):
        rows = [
            {
                "id": "riseup",
                "name": "RiseupVPN",
                "description": "Riseup",
                "requires_auth": False,
                "available": True,
                "server_count": 16,
                "country_count": 4,
                "error": None,
            }
        ]
        with mock.patch.object(cli, "list_providers", return_value=rows):
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                code = cli.main(["vpn", "providers", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(err.getvalue(), "")
        data = json.loads(out.getvalue())
        self.assertTrue(data["ok"])
        self.assertEqual(data["providers"], rows)

    def test_vpn_countries_json_and_provider_filter(self):
        rows = [
            {
                "code": "DE",
                "name": "Germany",
                "region": "Europe",
                "servers": 6,
                "providers": ["coopvpn"],
                "best_ping_ms": None,
                "best_speed_mbps": None,
            }
        ]
        with mock.patch.object(cli, "list_all_countries", return_value=(rows, {"vpngate": "down"})) as lac:
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["vpn", "countries", "--provider", "coopvpn", "--json"])
        self.assertEqual(code, 0)
        lac.assert_called_once_with(provider="coopvpn")
        data = json.loads(out.getvalue())
        self.assertTrue(data["ok"])
        self.assertEqual(data["countries"], rows)
        self.assertEqual(data["providers_queried"], ["coopvpn"])
        self.assertEqual(data["provider_errors"], {"vpngate": "down"})

    def test_vpn_list_json(self):
        srv = vpn_providers.VpnServer(
            id="coopvpn:1.2.3.4:1194:udp",
            provider="coopvpn",
            provider_name="CoopVPN",
            hostname="1.2.3.4",
            ip="1.2.3.4",
            port=1194,
            proto="udp",
            country_code="DE",
            country_name="Germany",
            city="Nuremberg",
        )
        with mock.patch.object(cli, "fetch_all_servers", return_value=([srv], {})) as fas:
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["vpn", "list", "--country", "DE", "--provider", "coopvpn", "--limit", "5", "--json"])
        self.assertEqual(code, 0)
        fas.assert_called_once_with(country="DE", provider="coopvpn", limit=5)
        data = json.loads(out.getvalue())
        self.assertTrue(data["ok"])
        self.assertEqual(data["country"], "DE")
        self.assertEqual(data["country_name"], "Germany")
        self.assertEqual(len(data["servers"]), 1)
        self.assertEqual(data["servers"][0]["id"], "coopvpn:1.2.3.4:1194:udp")

    def test_vpn_status_no_egress_json(self):
        backend = mock.Mock()
        backend.status.return_value = {
            "running": True,
            "pid": 1234,
            "target_country": "NL",
            "provider": "riseup",
            "provider_name": "RiseupVPN",
            "server": "51.15.1.1",
            "remote": "51.15.1.1:1194",
            "hostname": "vpn01-ams.riseup.net",
            "ip": "",
            "city": "",
            "egress": vpn_backend.EGRESS_DOWN,
            "firewall": True,
            "dns": "1.1.1.1",
            "tunnel_if": "utun4",
            "connected_at": 1700000000.5,
            "ping_ms": 0,
            "speed_mbps": 0.0,
            "bytes_in": 100,
            "bytes_out": 200,
            "servers": [{"ip": "51.15.1.1", "port": 1194, "proto": "udp", "hostname": "vpn01-ams.riseup.net"}],
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["vpn", "status", "--no-egress", "--json"])
        self.assertEqual(code, 0)
        backend.status.assert_called_once_with(check_egress=False)
        data = json.loads(out.getvalue())
        self.assertTrue(data["ok"])
        self.assertTrue(data["running"])
        self.assertEqual(data["bytes_in"], 100)
        self.assertEqual(data["bytes_out"], 200)
        self.assertEqual(data["provider"], "riseup")
        self.assertIsNone(data["error"])

    def test_vpn_start_json_routes_noise_to_stderr_and_handles_failure(self):
        backend = mock.Mock()
        backend.start.return_value = {
            "started": True,
            "running": True,
            "already_running": False,
            "pid": 4242,
            "target_country": "NL",
            "provider": "riseup",
            "provider_name": "RiseupVPN",
            "server": "51.15.1.1",
            "remote": "51.15.1.1:1194",
            "hostname": "vpn01-ams.riseup.net",
            "ip": "51.15.1.1",
            "city": "Amsterdam",
            "country_code": "NL",
            "egress": vpn_backend.EGRESS_US,
            "firewall": True,
            "dns": "1.1.1.1",
            "tunnel_if": "utun4",
            "connected_at": 1700000000.0,
            "bytes_in": 0,
            "bytes_out": 0,
            "servers": [{"ip": "51.15.1.1", "port": 1194, "proto": "udp", "hostname": "vpn01-ams.riseup.net"}],
        }
        with mock.patch.object(cli.sys, "platform", "darwin"):
            with mock.patch.object(cli, "VpnBackend", return_value=backend) as cls:
                with mock.patch.object(cli, "read_state", return_value={}):
                    with mock.patch.object(cli, "disable_system_proxy", return_value={"service": "Wi-Fi"}):
                        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                            code = cli.main([
                                "vpn", "start", "--country", "NL", "--provider", "riseup",
                                "--server-id", "riseup:vpn01:1194:udp", "--switch", "--json",
                            ])
        self.assertEqual(code, 0)
        cls.assert_called_once_with(killswitch=True, country="NL", provider="riseup")
        backend.start.assert_called_once_with(
            index=0, count=8, server_id="riseup:vpn01:1194:udp", switch=True
        )
        # Stdout must be ONLY one valid JSON object; proxy-stop goes to stderr
        data = json.loads(out.getvalue())
        self.assertTrue(data["ok"])
        self.assertTrue(data["started"])
        self.assertFalse(data["already_running"])
        self.assertIn("Stopping the local HTTP proxy", err.getvalue())

        # Failure path still prints valid JSON with ok: false and exits 1
        backend.start.side_effect = vpn_backend.VpnBackendError("auth failed")
        with mock.patch.object(cli.sys, "platform", "darwin"):
            with mock.patch.object(cli, "VpnBackend", return_value=backend):
                with mock.patch.object(cli, "read_state", return_value={}):
                    with mock.patch.object(cli, "disable_system_proxy", return_value={"service": "Wi-Fi"}):
                        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                            code = cli.main(["vpn", "start", "--json"])
        self.assertEqual(code, 1)
        fail_data = json.loads(out.getvalue())
        self.assertFalse(fail_data["ok"])
        self.assertFalse(fail_data["running"])
        self.assertIn("auth failed", fail_data["error"])

    def test_vpn_stop_rotate_and_speedtest_json(self):
        backend = mock.Mock()
        backend.stop.return_value = True
        backend.read_state.return_value = {"firewall": False}
        with mock.patch.object(cli.sys, "platform", "darwin"):
            with mock.patch.object(cli, "VpnBackend", return_value=backend):
                with redirect_stdout(io.StringIO()) as out:
                    code = cli.main(["vpn", "stop", "--json"])
        self.assertEqual(code, 0)
        stop_data = json.loads(out.getvalue())
        self.assertEqual(
            stop_data,
            {"ok": True, "stopped": True, "was_running": True, "firewall": False, "error": None},
        )

        backend.rotate.return_value = {
            "started": True,
            "running": True,
            "already_running": False,
            "pid": 8888,
            "egress": vpn_backend.EGRESS_US,
            "ip": "1.2.3.4",
            "servers": [],
        }
        with mock.patch.object(cli.sys, "platform", "darwin"):
            with mock.patch.object(cli, "VpnBackend", return_value=backend):
                with redirect_stdout(io.StringIO()) as out:
                    code = cli.main(["vpn", "rotate", "--provider", "coopvpn", "--json"])
        self.assertEqual(code, 0)
        rot_data = json.loads(out.getvalue())
        self.assertTrue(rot_data["ok"])
        self.assertTrue(rot_data["started"])

        backend.speedtest.return_value = {
            "ok": True,
            "download_mbps": 42.5,
            "latency_ms": 18.2,
            "ip": "1.2.3.4",
            "country_code": "US",
            "error": None,
        }
        with mock.patch.object(cli, "VpnBackend", return_value=backend):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["vpn", "speedtest", "--json"])
        self.assertEqual(code, 0)
        sp_data = json.loads(out.getvalue())
        self.assertEqual(sp_data["download_mbps"], 42.5)
        self.assertEqual(sp_data["latency_ms"], 18.2)
