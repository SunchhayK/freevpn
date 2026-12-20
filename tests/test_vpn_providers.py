"""Offline unit tests for multi-provider OpenVPN support, sanitization, and JSON CLI."""

from __future__ import annotations

import base64
import io
import json
import math
import os
import socket
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from us_proxy import COUNTRY_REGIONS, SUPPORTED_COUNTRIES, country_region
from us_proxy import cli, geo, latency, vpn_backend, vpn_providers, vpngate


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

    def test_vpn_stop_json_failure_keeps_the_stop_fields(self):
        backend = mock.Mock()
        backend.stop.side_effect = vpn_backend.VpnBackendError("prompt cancelled")
        backend.read_state.return_value = {"firewall": True}
        with mock.patch.object(cli.sys, "platform", "darwin"):
            with mock.patch.object(cli, "VpnBackend", return_value=backend):
                with redirect_stdout(io.StringIO()) as out:
                    code = cli.main(["vpn", "stop", "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(
            json.loads(out.getvalue()),
            {
                "ok": False,
                "stopped": False,
                "was_running": False,
                "firewall": True,
                "stop_reason": "",
                "stopped_at": None,
                "error": "prompt cancelled",
            },
        )

    def test_vpn_stop_rotate_and_speedtest_json(self):
        backend = mock.Mock()
        backend.stop.return_value = True
        backend.read_state.return_value = {
            "firewall": False,
            "stop_reason": "stopped",
            "stopped_at": 1_700_000_000.5,
        }
        with mock.patch.object(cli.sys, "platform", "darwin"):
            with mock.patch.object(cli, "VpnBackend", return_value=backend):
                with redirect_stdout(io.StringIO()) as out:
                    code = cli.main(["vpn", "stop", "--json"])
        self.assertEqual(code, 0)
        stop_data = json.loads(out.getvalue())
        # Same stop fields as ``vpn status --json``, read after the stop.
        self.assertEqual(
            stop_data,
            {
                "ok": True,
                "stopped": True,
                "was_running": True,
                "firewall": False,
                "stop_reason": "stopped",
                "stopped_at": 1_700_000_000.5,
                "error": None,
            },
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


US_GEO = geo.GeoInfo(ip="47.185.19.135", country="United States", country_code="US", city="Dallas")
DE_GEO = geo.GeoInfo(ip="203.0.113.5", country="Germany", country_code="DE", city="Berlin")


def _latency_server(provider, ip, country="US", user=""):
    return vpn_providers.VpnServer(
        id=f"{provider}:{ip}:1194:udp",
        provider=provider,
        provider_name={"riseup": "RiseupVPN", "coopvpn": "CoopVPN"}.get(provider, "VPNGate"),
        hostname=ip,
        ip=ip,
        port=1194,
        proto="udp",
        country_code=country,
        country_name=geo.country_name(country),
        username=user,
        password=user,
        config_ovpn=_sample_ovpn(ip=ip),
    )


def _table_prober(table):
    calls = []

    def prober(ip, port, proto, *, timeout=1.5, source_ip=None, has_tls_key=False):
        calls.append(ip)
        value = table.get(ip)
        if value is False:
            return latency.ProbeResult(ip, port, proto, False, None, time.time())
        return latency.ProbeResult(ip, port, proto, True, value, time.time())

    prober.calls = calls
    return prober


class TestLatencyCli(unittest.TestCase):
    def setUp(self):
        latency.DEFAULT_CACHE.clear()
        self.servers = [
            _latency_server("vpngate", "1.2.3.4", user="vpn"),
            _latency_server("riseup", "51.15.1.1"),
            _latency_server("coopvpn", "185.1.1.1"),
            _latency_server("riseup", "51.15.9.9", country="NL"),
        ]
        self.servers[0].ping_ms = 90
        self.table = {"1.2.3.4": 41, "51.15.1.1": 28, "185.1.1.1": False, "51.15.9.9": 17}

    def tearDown(self):
        latency.DEFAULT_CACHE.clear()

    def test_vpn_list_probe_json_ranks_by_measured_latency(self):
        us = [s for s in self.servers if s.country_code == "US"]
        prober = _table_prober(self.table)
        with mock.patch.object(cli, "fetch_all_servers", return_value=(us, {})) as fas, \
                mock.patch.object(latency, "probe_server_latency", prober):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["vpn", "list", "--country", "US", "--probe", "--limit", "2", "--json"])
        self.assertEqual(code, 0)
        fas.assert_called_once_with(country="US", provider=None)
        data = json.loads(out.getvalue())
        self.assertEqual([p["id"] for p in data["providers"]], ["riseup", "vpngate", "coopvpn"])
        self.assertEqual(data["providers"][0]["measured_ping_ms"], 28)
        self.assertFalse(data["providers"][2]["reachable"])
        self.assertEqual(data["best_provider"], "riseup")
        self.assertEqual([s["ip"] for s in data["servers"]], ["51.15.1.1", "1.2.3.4"])
        self.assertEqual((data["servers"][1]["ping_ms"], data["servers"][1]["measured_ping_ms"]), (41, 41))
        self.assertEqual(sorted(prober.calls), ["1.2.3.4", "185.1.1.1", "51.15.1.1"])

        # Text mode prints the provider summary and a latency table.
        with mock.patch.object(cli, "fetch_all_servers", return_value=(us, {})), \
                mock.patch.object(latency, "probe_server_latency", prober):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["vpn", "list", "--probe", "--provider", "auto"])
        self.assertEqual(code, 0)
        self.assertIn("RiseupVPN 28 ms", out.getvalue())

    def test_vpn_countries_json_provider_details_with_and_without_probe(self):
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=(self.servers, {})):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["vpn", "countries", "--json"])
        self.assertEqual(code, 0)
        rows = {r["code"]: r for r in json.loads(out.getvalue())["countries"]}
        us = rows["US"]
        self.assertEqual(us["best_provider"], "vpngate")  # only reported ping known
        self.assertEqual(us["best_ping_ms"], 90)
        self.assertFalse(us["latency_measured"])
        self.assertEqual([d["id"] for d in us["provider_details"]], ["vpngate", "riseup", "coopvpn"])

        prober = _table_prober(self.table)
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=(self.servers, {})), \
                mock.patch.object(cli, "fetch_all_servers", return_value=(self.servers, {})), \
                mock.patch.object(latency, "probe_server_latency", prober):
            with redirect_stdout(io.StringIO()) as out:
                code = cli.main(["vpn", "countries", "--probe", "--provider", "auto", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        rows = {r["code"]: r for r in data["countries"]}
        self.assertEqual(data["providers_queried"], list(vpn_providers.PROVIDERS.keys()))
        self.assertEqual(rows["US"]["best_provider"], "riseup")
        self.assertEqual(rows["US"]["best_ping_ms"], 28)
        self.assertTrue(rows["US"]["latency_measured"])
        self.assertEqual(rows["US"]["providers"], ["riseup", "vpngate", "coopvpn"])
        self.assertEqual(rows["NL"]["best_ping_ms"], 17)
        self.assertEqual(len(prober.calls), 4)

    def test_start_accepts_auto_alias_and_status_reports_mode(self):
        backend = mock.Mock()
        backend.start.return_value = {
            "started": True, "running": True, "pid": 1, "egress": vpn_backend.EGRESS_US,
            "provider": "riseup", "provider_name": "RiseupVPN", "servers": [],
            "requested_provider": "", "auto_provider": True, "measured_ping_ms": 28, "ping_ms": 28,
        }
        with mock.patch.object(cli.sys, "platform", "darwin"), \
                mock.patch.object(cli, "VpnBackend", return_value=backend) as cls, \
                mock.patch.object(cli, "read_state", return_value={}), \
                mock.patch.object(cli, "disable_system_proxy", return_value={"service": "Wi-Fi"}):
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                code = cli.main(["vpn", "start", "--provider", "auto", "--json"])
        self.assertEqual(code, 0)
        cls.assert_called_once_with(killswitch=True, provider="all")
        data = json.loads(out.getvalue())
        self.assertTrue(data["auto_provider"])
        self.assertEqual(data["requested_provider"], "")
        self.assertEqual(data["measured_ping_ms"], 28)

        pinned = cli._vpn_status_payload({"running": True, "requested_provider": "coopvpn"})
        self.assertFalse(pinned["auto_provider"])
        self.assertEqual(pinned["requested_provider"], "coopvpn")


class TestAutoLatencyBackend(unittest.TestCase):
    def _backend(self, tmp, table, geo_lookup=None, provider="auto"):
        holder = {}
        runner = FakeRunner(on_run=lambda batch: holder["backend"].pid_file.write_text("4242\n"))
        backend = vpn_backend.VpnBackend(
            state_dir=tmp,
            runner=runner,
            geo_lookup=geo_lookup or (lambda **kw: US_GEO),
            openvpn="/opt/homebrew/sbin/openvpn",
            provider=provider,
            prober=_table_prober(table),
        )
        holder["backend"] = backend
        stops = []

        def fake_stop(*args, **kwargs):
            stops.append(1)
            try:
                backend.pid_file.unlink()
            except OSError:
                pass
            return True

        backend.stop = fake_stop
        return backend, runner, stops

    def _servers(self):
        return [
            _latency_server("riseup", "51.15.1.1"),
            _latency_server("vpngate", "1.2.3.4", user="vpn"),
            _latency_server("coopvpn", "185.1.1.1"),
        ]

    def test_auto_rotation_moves_across_providers_and_wraps(self):
        table = {"185.1.1.1": 20, "51.15.1.1": 30, "1.2.3.4": 40}
        with tempfile.TemporaryDirectory() as tmp:
            backend, _runner, _stops = self._backend(tmp, table)
            self.assertEqual(backend.provider, "all")
            with mock.patch.object(vpn_backend.VpnBackend, "list_servers", return_value=self._servers()), \
                    mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                first = backend.start(timeout=0.05, poll_interval=0.0)
                self.assertTrue(first["running"])
                self.assertEqual((first["provider"], first["ping_ms"], first["measured_ping_ms"]), ("coopvpn", 20, 20))
                self.assertTrue(first["auto_provider"])
                self.assertEqual(first["requested_provider"], "")
                seen = [first["provider"]]
                for _ in range(3):
                    res = backend.rotate(index_next=8, count=8, timeout=0.05, poll_interval=0.0)
                    self.assertTrue(res["running"])
                    seen.append(res["provider"])
                status = backend.status(check_egress=False)
        self.assertEqual(seen, ["coopvpn", "riseup", "vpngate", "coopvpn"])
        self.assertTrue(status["auto_provider"])
        self.assertEqual(status["measured_ping_ms"], 20)

    def test_helper_fails_over_to_next_provider_batch(self):
        table = {"185.1.1.1": 20, "51.15.1.1": 30, "1.2.3.4": 40}
        holder = {}

        def geo_lookup(**kwargs):
            profile = holder["backend"].profile_file.read_text(encoding="utf-8")
            return US_GEO if "51.15.1.1" in profile else DE_GEO

        with tempfile.TemporaryDirectory() as tmp:
            backend, runner, _stops = self._backend(tmp, table, geo_lookup=geo_lookup)
            holder["backend"] = backend
            backend._helper_active = lambda: True
            launches = []

            def run_start(state_dir, user, requires_auth=True):
                launches.append(backend.profile_file.read_text(encoding="utf-8"))
                backend.pid_file.write_text("4242\n")

            with mock.patch.object(vpn_backend.VpnBackend, "list_servers", return_value=self._servers()), \
                    mock.patch.object(vpn_backend, "_pid_alive", return_value=True), \
                    mock.patch.object(vpn_backend.privileged_helper, "run_start", side_effect=run_start):
                res = backend.start(timeout=0.05, poll_interval=0.0)
            self.assertTrue(res["running"])
            self.assertEqual(res["provider"], "riseup")
            self.assertEqual(res["egress"], vpn_backend.EGRESS_US)
            self.assertIn("185.1.1.1", res["bad_servers"])
            self.assertEqual(len(launches), 2)
            self.assertIn("185.1.1.1", launches[0])
            self.assertEqual(runner.calls, [])

        # Without the helper only the fastest batch is tried: one admin prompt.
        with tempfile.TemporaryDirectory() as tmp:
            backend, runner, _stops = self._backend(tmp, table, geo_lookup=lambda **kw: DE_GEO)
            backend._helper_active = lambda: False
            with mock.patch.object(vpn_backend.VpnBackend, "list_servers", return_value=self._servers()), \
                    mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                res = backend.start(timeout=0.05, poll_interval=0.0)
            self.assertFalse(res["running"])
            self.assertEqual(res["provider"], "coopvpn")
            self.assertEqual(len(runner.calls), 1)

    def test_pinned_provider_rotation_cycles_relays_and_wraps(self):
        relays = [
            _latency_server("riseup", "51.15.1.1"),
            _latency_server("riseup", "51.15.1.2"),
            _latency_server("riseup", "51.15.1.3"),
        ]
        table = {"51.15.1.1": 15, "51.15.1.2": 25, "51.15.1.3": 35}
        with tempfile.TemporaryDirectory() as tmp:
            backend, _runner, _stops = self._backend(tmp, table, provider="riseup")
            with mock.patch.object(vpn_backend.VpnBackend, "list_servers", return_value=relays), \
                    mock.patch.object(vpn_backend, "_pid_alive", return_value=True):
                first = backend.start(count=8, timeout=0.05, poll_interval=0.0)
                self.assertTrue(first["running"])
                self.assertFalse(first["auto_provider"])
                self.assertEqual(first["requested_provider"], "riseup")
                seen = [first["server"]]
                for _ in range(3):
                    res = backend.rotate(index_next=8, count=8, timeout=0.05, poll_interval=0.0)
                    self.assertTrue(res["running"])
                    seen.append(res["server"])
        self.assertEqual(seen, ["51.15.1.1", "51.15.1.2", "51.15.1.3", "51.15.1.1"])

    def test_helper_stops_immediately_on_local_leak_protection_error(self):
        table = {"185.1.1.1": 20, "51.15.1.1": 30, "1.2.3.4": 40}
        with tempfile.TemporaryDirectory() as tmp:
            backend, _runner, _stops = self._backend(tmp, table)
            backend._helper_active = lambda: True
            launches = []

            def run_start(state_dir, user, requires_auth=True):
                launches.append(1)
                backend.pid_file.write_text("4242\n")

            with mock.patch.object(vpn_backend.VpnBackend, "list_servers", return_value=self._servers()), \
                    mock.patch.object(vpn_backend, "_pid_alive", return_value=True), \
                    mock.patch.object(vpn_backend.privileged_helper, "run_start", side_effect=run_start), \
                    mock.patch.object(
                        backend,
                        "_apply_leak_protection",
                        side_effect=vpn_backend.VpnBackendError("pfctl failed"),
                    ):
                res = backend.start(timeout=0.05, poll_interval=0.0)
            self.assertFalse(res["running"])
            self.assertEqual(res["egress"], vpn_backend.EGRESS_US)
            self.assertIn("pfctl failed", res["error"])
            self.assertEqual(len(launches), 1)
            self.assertEqual(res.get("bad_servers", []), [])


VPNBOOK_SERVERS = [
    {"id": "us16", "name": "US Server 1", "hostname": "us16.vpnbook.com",
     "ipAddress": "147.135.15.16", "countryCode": "US", "countryName": "United States"},
    {"id": "ca149", "name": "Canada Server 1", "hostname": "ca149.vpnbook.com",
     "ipAddress": "144.217.253.149", "countryCode": "CA", "countryName": "Canada"},
    {"id": "uk205", "name": "UK Server 1", "hostname": "uk205.vpnbook.com",
     "ipAddress": "145.239.252.205", "countryCode": "GB", "countryName": "United Kingdom"},
    # Not a vpnbook.com host: must never reach the download API or a remote line.
    {"id": "evil", "name": "Evil", "hostname": "evil.example.com",
     "ipAddress": "6.6.6.6", "countryCode": "US", "countryName": "United States"},
]


def _vpnbook_rsc_page(password: str = "94ewr2x") -> str:
    """Mimic the live page: server JSON and copy-button password in RSC chunks."""
    rsc = (
        '5:["$","div",null,{"servers":' + json.dumps(VPNBOOK_SERVERS, separators=(",", ":"))
        + ',"protocols":{"tcp443":{"name":"TCP 443"},"udp25000":{"name":"UDP 25000"}}}]\n'
        '6:[["$","code",null,{"children":"vpnbook"}],["$","$L1f",null,{"text":"vpnbook"}],'
        f'["$","code",null,{{"children":"{password}"}}],["$","$L1f",null,{{"text":"{password}"}}],'
        '["$","p",null,{"children":"Last updated: Dec 8, 2026"}]]\n'
    )
    chunk = json.dumps(rsc)  # a JS string literal, as Next.js emits it
    return (
        "<html><body><h1>Free OpenVPN</h1>"
        f"<script>self.__next_f.push([1,{chunk}])</script>"
        "</body></html>"
    )


def _vpnbook_html_page(password: str = "94ewr2x") -> str:
    """Rendered HTML only (no RSC JSON): table rows and the Password <code> block."""
    return (
        '<div><label class="text-xs">Username</label><div><code class="font-mono">vpnbook</code>'
        '<button>Copy</button></div></div>'
        '<div><label class="text-xs">Password</label><div class="mt-1"><code class="font-mono">'
        f"{password}</code><button>Copy</button></div></div>"
        "<p>Last updated: Dec 8, 2026</p>"
        "<table><tbody>"
        '<tr><th scope="row" class="px-4">us16.vpnbook.com</th><td class="px-4">United States</td></tr>'
        '<tr><th scope="row" class="px-4">de20.vpnbook.com</th><td class="px-4">Germany</td></tr>'
        '<tr><th scope="row" class="px-4">uk68.vpnbook.com</th><td class="px-4">United Kingdom</td></tr>'
        "</tbody></table>"
    )


def _vpnbook_ovpn(ip: str, port: int, proto: str, dev: str = "tun1") -> str:
    return (
        "client\n"
        f"dev {dev}\n"
        f"proto {proto}\n"
        f"remote {ip} {port}\n"
        "auth-user-pass\n"
        "cipher AES-256-GCM\n"
        "auth SHA256\n"
        "data-ciphers AES-256-GCM:AES-128-GCM\n"
        "redirect-gateway\n"
        f"<ca>\n{SAMPLE_CA}\n</ca>\n"
        f"<cert>\n{SAMPLE_CERT}\n</cert>\n"
        f"<key>\n{SAMPLE_PKCS8_KEY}\n</key>\n"
    )


class TestVpnBookProvider(unittest.TestCase):
    def _fetcher(self, page, calls):
        def fetcher(url, timeout):
            calls.append(url)
            if url == vpn_providers.VPNBOOK_PAGE_URL:
                return page
            if url.startswith("https://www.vpnbook.com/api/openvpn?"):
                query = dict(p.split("=", 1) for p in url.split("?", 1)[1].split("&"))
                port, proto = (443, "tcp") if query["protocol"] == "tcp443" else (25000, "udp")
                dev = "tun1" if proto == "tcp" else "tun2"
                return _vpnbook_ovpn(query.get("ip") or query["hostname"], port, proto, dev)
            raise AssertionError(f"Unexpected URL: {url}")

        return fetcher

    def test_registered_and_exported(self):
        self.assertIsInstance(vpn_providers.PROVIDERS["vpnbook"], vpn_providers.VpnBookProvider)
        for name in ("VpnBookProvider", "VPNBOOK_PAGE_URL", "VPNBOOK_OVPN_URL"):
            self.assertIn(name, vpn_providers.__all__)
        self.assertEqual(vpn_providers.VPNBOOK_PAGE_URL, "https://www.vpnbook.com/freevpn/openvpn")
        prov = vpn_providers.VpnBookProvider()
        self.assertFalse(prov.requires_auth)
        self.assertEqual(prov.name, "VPNBook")

        from us_proxy import scoring
        from us_proxy.commands import reputation_cmd

        self.assertEqual(scoring.PROVIDER_PRIORS["vpnbook"], 0.7)
        self.assertEqual(reputation_cmd.PROVIDER_CACHE_FILES["vpnbook"], ("vpnbook_page.html",))

    def test_parses_rsc_json_servers_and_password(self):
        page = _vpnbook_rsc_page()
        rows = vpn_providers.parse_vpnbook_servers(page)
        self.assertEqual(
            [(r["hostname"], r["ip"], r["country_code"]) for r in rows],
            [
                ("us16.vpnbook.com", "147.135.15.16", "US"),
                ("ca149.vpnbook.com", "144.217.253.149", "CA"),
                ("uk205.vpnbook.com", "145.239.252.205", "GB"),
            ],
        )
        self.assertEqual(rows[0]["name"], "US Server 1")
        self.assertEqual(vpn_providers.parse_vpnbook_credentials(page), ("vpnbook", "94ewr2x"))

    def test_html_fallback_parses_table_and_code_block(self):
        page = _vpnbook_html_page(password="Zq7&amp;x1")
        rows = vpn_providers.parse_vpnbook_servers(page)
        self.assertEqual(
            [(r["hostname"], r["ip"], r["country_code"], r["country_name"]) for r in rows],
            [
                ("us16.vpnbook.com", "", "US", "United States"),
                ("de20.vpnbook.com", "", "DE", "Germany"),
                ("uk68.vpnbook.com", "", "GB", "United Kingdom"),
            ],
        )
        self.assertEqual(vpn_providers.parse_vpnbook_credentials(page), ("vpnbook", "Zq7&x1"))

    def test_bare_hostname_and_faq_password_fallbacks(self):
        page = (
            "<p>Any of these: us178.vpnbook.com, fr231.vpnbook.com, uk205.vpnbook.com.</p>"
            "<p>Username: vpnbook. Password: s3cr3t. The same login works everywhere.</p>"
        )
        rows = vpn_providers.parse_vpnbook_servers(page)
        self.assertEqual(
            [(r["hostname"], r["country_code"]) for r in rows],
            [("us178.vpnbook.com", "US"), ("fr231.vpnbook.com", "FR"), ("uk205.vpnbook.com", "GB")],
        )
        self.assertEqual(vpn_providers.parse_vpnbook_credentials(page)[1], "s3cr3t")
        self.assertEqual(vpn_providers.parse_vpnbook_credentials("<p>nothing</p>"), ("vpnbook", ""))

    def test_fetch_servers_two_endpoints_per_server_and_country_filter(self):
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.VpnBookProvider(cache_dir=tmp, fetcher=self._fetcher(_vpnbook_rsc_page(), calls))
            servers = prov.fetch_servers()
            self.assertEqual(calls, [vpn_providers.VPNBOOK_PAGE_URL])
            self.assertEqual(len(servers), 6)
            self.assertEqual(
                [(s.hostname, s.port, s.proto) for s in servers[:2]],
                [("us16.vpnbook.com", 443, "tcp"), ("us16.vpnbook.com", 25000, "udp")],
            )
            self.assertNotIn("evil.example.com", {s.hostname for s in servers})
            first = servers[0]
            self.assertEqual(first.id, "vpnbook:us16.vpnbook.com:443:tcp")
            self.assertEqual((first.provider, first.provider_name), ("vpnbook", "VPNBook"))
            self.assertEqual((first.ip, first.country_code, first.country_name),
                             ("147.135.15.16", "US", "United States"))
            self.assertEqual((first.username, first.password), ("vpnbook", "94ewr2x"))
            self.assertTrue(first.mergeable)
            self.assertEqual(first.config_ovpn, "")

            gb = prov.fetch_servers(country="uk")
            self.assertEqual({s.hostname for s in gb}, {"uk205.vpnbook.com"})
            self.assertEqual(len(gb), 2)
            self.assertEqual(prov.fetch_servers(country="JP"), [])
            # The page is cached: no second page download.
            self.assertEqual(calls.count(vpn_providers.VPNBOOK_PAGE_URL), 1)

    def test_lazy_ovpn_resolution_normalizes_dev_and_caches(self):
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.VpnBookProvider(cache_dir=tmp, fetcher=self._fetcher(_vpnbook_rsc_page(), calls))
            tcp, udp = prov.fetch_servers(country="US")
            cfg = tcp.resolve_config()
            self.assertEqual(
                calls[-1],
                "https://www.vpnbook.com/api/openvpn?hostname=us16.vpnbook.com&protocol=tcp443&ip=147.135.15.16",
            )
            lines = cfg.splitlines()
            self.assertIn("dev tun", lines)
            self.assertNotIn("dev tun1", lines)
            self.assertIn("remote 147.135.15.16 443", lines)
            self.assertIn("cipher AES-256-GCM", lines)
            self.assertIn("<key>", lines)
            self.assertEqual((tcp.port, tcp.proto), (443, "tcp"))

            udp_cfg = udp.resolve_config()
            self.assertIn("protocol=udp25000", calls[-1])
            self.assertIn("dev tun\n", udp_cfg)
            self.assertNotIn("tun2", udp_cfg)

            cached = Path(tmp) / "vpnbook_us16.vpnbook.com_tcp443.ovpn"
            self.assertEqual(cached.stat().st_mode & 0o777, 0o600)
            # A fresh server object reuses the cached profile.
            before = len(calls)
            again = prov.fetch_servers(country="US")[0]
            self.assertEqual(again.resolve_config(), cfg)
            self.assertEqual(len(calls), before)

    def test_ovpn_url_without_ip_and_normalizer(self):
        self.assertEqual(
            vpn_providers.VpnBookProvider.ovpn_url("de20.vpnbook.com", "udp25000"),
            "https://www.vpnbook.com/api/openvpn?hostname=de20.vpnbook.com&protocol=udp25000",
        )
        self.assertEqual(
            vpn_providers.normalize_vpnbook_ovpn("client\r\ndev tun12\r\n  dev   tun3  \ndev tap0\n"),
            "client\ndev tun\n  dev   tun\ndev tap0\n",
        )

    def test_html_fallback_servers_use_hostname_as_remote(self):
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.VpnBookProvider(cache_dir=tmp, fetcher=self._fetcher(_vpnbook_html_page(), calls))
            de = prov.fetch_servers(country="DE")
            self.assertEqual([s.ip for s in de], ["de20.vpnbook.com", "de20.vpnbook.com"])
            cfg = de[0].resolve_config()
            self.assertTrue(calls[-1].endswith("hostname=de20.vpnbook.com&protocol=tcp443"))
            self.assertIn("remote de20.vpnbook.com 443", cfg)

    def test_errors_when_page_lacks_servers_password_or_profile(self):
        cases = {
            "no servers": "<p>Username: vpnbook. Password: abc123.</p>",
            "no password": _vpnbook_html_page().replace("94ewr2x", ""),
        }
        for label, page in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                prov = vpn_providers.VpnBookProvider(cache_dir=tmp, fetcher=lambda url, t, p=page: p)
                with self.assertRaises(vpn_providers.VpnProviderError):
                    prov.fetch_servers()

        def fetcher(url, timeout):
            if url == vpn_providers.VPNBOOK_PAGE_URL:
                return _vpnbook_rsc_page()
            return "<!doctype html><p>Server error</p>"

        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.VpnBookProvider(cache_dir=tmp, fetcher=fetcher)
            server = prov.fetch_servers(country="CA")[0]
            with self.assertRaises(vpn_providers.VpnProviderError):
                server.resolve_config()

    def test_backend_profile_keeps_modern_ciphers_and_writes_credentials(self):
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.VpnBookProvider(cache_dir=tmp, fetcher=self._fetcher(_vpnbook_rsc_page(), calls))
            servers = prov.fetch_servers(country="US")
            backend = vpn_backend.VpnBackend(state_dir=Path(tmp) / "state", country="US")
            text = backend.build_profile(servers, Path(tmp) / "p.ovpn", allow_cert_filter=True).read_text("utf-8")
            lines = text.splitlines()
            self.assertEqual(len(backend.usable_candidates), 2)
            self.assertIn("remote 147.135.15.16 443 tcp", lines)
            self.assertIn("remote 147.135.15.16 25000 udp", lines)
            self.assertIn("cipher AES-256-GCM", lines)
            self.assertIn("auth SHA256", lines)
            self.assertIn("data-ciphers AES-256-GCM:AES-128-GCM", lines)
            self.assertNotIn("AES-128-CBC", text)
            self.assertNotIn("auth SHA1", lines)
            self.assertNotIn("redirect-gateway", lines)
            self.assertIn("dev tun", lines)
            self.assertTrue(any(ln.startswith("auth-user-pass ") for ln in lines))
            self.assertTrue(backend._last_requires_auth)


class TestCoopVpnLocationFallback(unittest.TestCase):
    def test_new_york_gateways_survive_missing_service_location(self):
        svc_payload = json.dumps(
            {
                "locations": {
                    "ashburn": {"country_code": "US", "display_name": "Ashburn", "label": "ashburn"},
                    "paris": {"country_code": "FR", "display_name": "Paris", "label": "paris"},
                },
                "openvpn_configuration": {"auth": "SHA512", "cipher": "AES-256-GCM"},
            }
        )

        def gw(location, ip, port=1194, transport="udp"):
            return {"type": "openvpn", "healthy": True, "overloaded": False, "location": location,
                    "ip_addr": ip, "host": ip, "port": port, "transport": transport, "load": 0}

        gw_payload = json.dumps(
            [
                gw("New York", "135.136.46.6"),
                gw("New York", "135.136.46.6", 80, "tcp"),
                gw("ashburn", "5.161.24.30"),
                gw("Paris", "51.159.77.59"),  # case differs from the service key
                gw("Montreal", "192.0.2.10"),  # absent from service, in fallback table
                gw("Germany", "192.0.2.11"),  # country name read via geo
                gw("ny", "192.0.2.12"),  # 2-letter junk must not become country "NY"
                gw("Atlantis", "192.0.2.13"),  # unknown: dropped
            ]
        )

        def fetcher(url, timeout):
            if url == vpn_providers.COOPVPN_SERVICE_URL:
                return svc_payload
            if url == vpn_providers.COOPVPN_GATEWAYS_URL:
                return gw_payload
            raise AssertionError(f"Unexpected URL: {url}")

        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.CoopVpnProvider(cache_dir=tmp, fetcher=fetcher)
            servers = prov.fetch_servers()
            by_ip = {}
            for s in servers:
                by_ip.setdefault(s.ip, set()).add((s.country_code, s.city))
            self.assertEqual(by_ip["135.136.46.6"], {("US", "New York")})
            self.assertEqual(by_ip["5.161.24.30"], {("US", "Ashburn")})
            self.assertEqual(by_ip["51.159.77.59"], {("FR", "Paris")})
            self.assertEqual(by_ip["192.0.2.10"], {("CA", "Montreal")})
            self.assertEqual(by_ip["192.0.2.11"], {("DE", "")})
            self.assertNotIn("192.0.2.12", by_ip)
            self.assertNotIn("192.0.2.13", by_ip)

            us = prov.fetch_servers(country="US")
            self.assertEqual(
                sorted({(s.ip, s.port, s.proto) for s in us}),
                [("135.136.46.6", 80, "tcp"), ("135.136.46.6", 1194, "udp"), ("5.161.24.30", 1194, "udp")],
            )
            self.assertIn("New York", prov.description)


def _fake_provider(pid, rows=(), *, gate=None, error=None):
    """A registry entry whose ``fetch_servers`` optionally blocks on ``gate``."""
    prov = mock.Mock(spec=vpn_providers.VpnProvider)
    prov.id = pid
    prov.name = pid
    prov.description = pid
    prov.requires_auth = False

    def fetch_servers(country=None, timeout=15.0, use_cache=True):
        if gate is not None:
            gate.wait(5)
        if error is not None:
            raise vpn_providers.VpnProviderError(error)
        return list(rows)

    prov.fetch_servers.side_effect = fetch_servers
    return prov


def _nl_server(pid, ip):
    return vpn_providers.VpnServer(
        id=f"{pid}:{ip}", provider=pid, provider_name=pid, hostname=ip, ip=ip,
        country_code="NL", country_name="Netherlands", city="Amsterdam",
    )


class TestStragglerGrace(unittest.TestCase):
    def setUp(self):
        self.gate = threading.Event()
        self.addCleanup(self.gate.set)

    def _registry(self):
        return {
            "riseup": _fake_provider("riseup", [_nl_server("riseup", "10.0.0.1")]),
            "coopvpn": _fake_provider("coopvpn", [_nl_server("coopvpn", "10.0.0.2")]),
            "vpngate": _fake_provider("vpngate", [_nl_server("vpngate", "10.0.0.3")], gate=self.gate),
        }

    def test_country_lookup_leaves_a_hung_provider_behind(self):
        with mock.patch.dict(vpn_providers.PROVIDERS, self._registry(), clear=True), \
                mock.patch.object(vpn_providers, "DEFAULT_STRAGGLER_GRACE", 0.1):
            started = time.monotonic()
            servers, errors = vpn_providers.fetch_all_servers(country="NL")
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2.0)
        self.assertEqual(sorted(s.provider for s in servers), ["coopvpn", "riseup"])
        self.assertEqual(errors, {})

    def test_explicit_grace_applies_to_a_full_listing(self):
        with mock.patch.dict(vpn_providers.PROVIDERS, self._registry(), clear=True):
            servers, _ = vpn_providers.fetch_all_servers(straggler_grace=0.05)
        self.assertEqual(sorted(s.provider for s in servers), ["coopvpn", "riseup"])

    def test_full_listing_and_infinite_grace_wait_for_every_provider(self):
        for kwargs in ({}, {"country": "NL", "straggler_grace": math.inf}):
            with self.subTest(**kwargs):
                gate = threading.Event()
                registry = self._registry()
                registry["vpngate"] = _fake_provider(
                    "vpngate", [_nl_server("vpngate", "10.0.0.3")], gate=gate
                )
                threading.Timer(0.3, gate.set).start()
                with mock.patch.dict(vpn_providers.PROVIDERS, registry, clear=True), \
                        mock.patch.object(vpn_providers, "DEFAULT_STRAGGLER_GRACE", 0.01):
                    servers, _ = vpn_providers.fetch_all_servers(**kwargs)
                self.assertEqual(
                    [s.provider for s in servers], ["riseup", "coopvpn", "vpngate"]
                )

    def test_no_grace_until_a_provider_returns_relays(self):
        # Providers that fail or return nothing never start the grace window.
        registry = {
            "riseup": _fake_provider("riseup", error="down"),
            "coopvpn": _fake_provider("coopvpn", []),
            "vpngate": _fake_provider("vpngate", [_nl_server("vpngate", "10.0.0.3")], gate=self.gate),
        }
        threading.Timer(0.2, self.gate.set).start()
        with mock.patch.dict(vpn_providers.PROVIDERS, registry, clear=True), \
                mock.patch.object(vpn_providers, "DEFAULT_STRAGGLER_GRACE", 0.01):
            servers, errors = vpn_providers.fetch_all_servers(country="NL")
        self.assertEqual([s.provider for s in servers], ["vpngate"])
        self.assertEqual(errors, {"riseup": "down"})

    def test_providers_that_never_answer_hit_the_hard_deadline(self):
        """Offline with a hung DNS lookup: every provider is out, none answers."""
        registry = {
            pid: _fake_provider(pid, [_nl_server(pid, "10.0.0.9")], gate=self.gate)
            for pid in ("riseup", "coopvpn", "vpngate")
        }
        for kwargs in ({}, {"country": "NL"}, {"country": "NL", "straggler_grace": math.inf}):
            with self.subTest(**kwargs):
                with mock.patch.dict(vpn_providers.PROVIDERS, registry, clear=True), \
                        mock.patch.object(vpn_providers, "FETCH_ALL_MIN_DEADLINE", 0.2):
                    started = time.monotonic()
                    servers, errors = vpn_providers.fetch_all_servers(timeout=0.01, **kwargs)
                    elapsed = time.monotonic() - started
                self.assertLess(elapsed, 2.0)
                self.assertEqual(servers, [])
                self.assertEqual(sorted(errors), ["coopvpn", "riseup", "vpngate"])
                self.assertIn("timed out", errors["riseup"])

    def test_an_explicit_provider_that_never_answers_hits_the_hard_deadline(self):
        """``vpn start/list --provider X`` with a hung DNS lookup is bounded too."""
        registry = {
            "riseup": _fake_provider("riseup", [_nl_server("riseup", "10.0.0.9")], gate=self.gate),
            "coopvpn": _fake_provider("coopvpn", [_nl_server("coopvpn", "10.0.0.2")]),
        }
        for kwargs in ({}, {"country": "NL"}):
            with self.subTest(**kwargs):
                with mock.patch.dict(vpn_providers.PROVIDERS, registry, clear=True), \
                        mock.patch.object(vpn_providers, "FETCH_ALL_MIN_DEADLINE", 0.2):
                    started = time.monotonic()
                    servers, errors = vpn_providers.fetch_all_servers(
                        provider="riseup", timeout=0.01, **kwargs
                    )
                    elapsed = time.monotonic() - started
                self.assertLess(elapsed, 2.0, "the fake blocks for 5 s; the deadline is 0.2 s")
                self.assertEqual(servers, [])
                self.assertEqual(list(errors), ["riseup"])
                self.assertIn("timed out after 0.2s", errors["riseup"])

    def test_an_explicit_provider_still_answers_and_fails_as_before(self):
        registry = {
            "riseup": _fake_provider("riseup", [_nl_server("riseup", "10.0.0.1")]),
            "coopvpn": _fake_provider("coopvpn", error="down"),
        }
        with mock.patch.dict(vpn_providers.PROVIDERS, registry, clear=True):
            servers, errors = vpn_providers.fetch_all_servers(provider="riseup", country="NL")
            self.assertEqual([s.ip for s in servers], ["10.0.0.1"])
            self.assertEqual(errors, {})
            servers, errors = vpn_providers.fetch_all_servers(provider="coopvpn")
            self.assertEqual(servers, [])
            self.assertEqual(errors, {"coopvpn": "down"})

    def test_grace_policy(self):
        policy = vpn_providers._straggler_grace
        default = vpn_providers.DEFAULT_STRAGGLER_GRACE
        self.assertEqual(policy(None, providers=5, country="US", use_cache=True), default)
        self.assertIsNone(policy(None, providers=5, country=None, use_cache=True))
        self.assertIsNone(policy(None, providers=5, country="US", use_cache=False))
        self.assertIsNone(policy(1.0, providers=1, country="US", use_cache=True))
        self.assertIsNone(policy(math.inf, providers=5, country="US", use_cache=True))
        self.assertEqual(policy(-3, providers=5, country=None, use_cache=False), 0.0)


class TestParallelResolution(unittest.TestCase):
    def test_resolves_lazy_configs_concurrently_in_order_with_fault_isolation(self):
        barrier = threading.Barrier(3, timeout=5)

        def lazy(name, fail=False):
            def resolve(timeout):
                barrier.wait()  # deadlocks unless three resolves overlap
                if fail:
                    raise vpn_providers.VpnProviderError(f"{name} down")
                return f"client\nremote {name} 1194 udp\n"
            return vpn_providers.VpnServer(
                id=name, provider="vpngate-mirror", provider_name="m", hostname=name,
                ip=name, _config_resolver=resolve,
            )

        held = vpn_providers.VpnServer(
            id="held", provider="vpngate", provider_name="v", hostname="h", ip="h",
            config_ovpn="client\nremote h 1194 udp\n",
        )
        a, b, c = lazy("a"), lazy("b", fail=True), lazy("c")
        out = vpn_providers.resolve_configs_parallel([a, held, b, c, a], timeout=2.0)
        self.assertEqual([r.server for r in out], [a, held, b, c, a])
        self.assertEqual([r.ok for r in out], [True, True, False, True, True])
        self.assertIn("remote a 1194", out[0].config)
        self.assertIs(out[0], out[4])  # same object resolved once
        self.assertIn("b down", out[2].error)
        self.assertEqual(out[2].config, "")

    def test_plain_config_objects_and_empty_profiles(self):
        plain = SimpleNamespace(config="client\n")
        empty = vpn_providers.VpnServer(
            id="e", provider="p", provider_name="p", hostname="e", ip="e",
            _config_resolver=lambda timeout: "",
        )
        out = vpn_providers.resolve_configs_parallel([plain, empty], max_workers=1)
        self.assertTrue(out[0].ok)
        self.assertFalse(out[1].ok)
        self.assertEqual(vpn_providers.resolve_configs_parallel([]), [])


class TestLeapCredentialFetches(unittest.TestCase):
    def _riseup_fetcher(self, calls, barrier=None):
        lock = threading.Lock()

        def fetcher(url, timeout):
            with lock:
                calls.append(url)
            if barrier is not None:
                barrier.wait()
            if url == vpn_providers.RISEUP_CERT_URL:
                time.sleep(0.05)  # let parallel resolves pile onto the flight
                return f"{SAMPLE_KEY}\n{SAMPLE_CERT}\n"
            if url == vpn_providers.RISEUP_CA_URL:
                return f"{SAMPLE_CA}\n"
            raise AssertionError(url)

        return fetcher

    def test_riseup_cert_and_ca_are_fetched_in_parallel(self):
        calls = []
        # Both requests must be in flight at once to pass the barrier.
        fetcher = self._riseup_fetcher(calls, threading.Barrier(2, timeout=5))
        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.RiseupProvider(cache_dir=tmp, fetcher=fetcher)
            ca, cert, key = prov._load_or_fetch_creds(5.0, True)
        self.assertEqual((ca, cert, key), (SAMPLE_CA, SAMPLE_CERT, SAMPLE_KEY))
        self.assertEqual(sorted(calls), sorted([vpn_providers.RISEUP_CERT_URL, vpn_providers.RISEUP_CA_URL]))

    def test_parallel_resolves_share_one_credential_fetch(self):
        for use_cache in (True, False):
            with self.subTest(use_cache=use_cache), tempfile.TemporaryDirectory() as tmp:
                calls = []
                prov = vpn_providers.RiseupProvider(cache_dir=tmp, fetcher=self._riseup_fetcher(calls))
                servers = [
                    vpn_providers.VpnServer(
                        id=f"r{i}", provider="riseup", provider_name="RiseupVPN",
                        hostname=f"10.0.0.{i}", ip=f"10.0.0.{i}",
                        _config_resolver=prov._make_resolver(
                            f"10.0.0.{i}", 1194, "udp", {}, use_cache=use_cache
                        ),
                    )
                    for i in range(6)
                ]
                out = vpn_providers.resolve_configs_parallel(servers, max_workers=6)
                self.assertTrue(all(r.ok for r in out))
                self.assertEqual(calls.count(vpn_providers.RISEUP_CERT_URL), 1)
                self.assertEqual(calls.count(vpn_providers.RISEUP_CA_URL), 1)

    def test_flight_failure_reaches_every_waiter_and_clears(self):
        prov = vpn_providers.RiseupProvider(cache_dir="/nonexistent-us-proxy-test")
        started = threading.Event()
        release = threading.Event()

        def leader_fetch():
            started.set()
            release.wait(5)
            raise vpn_providers.VpnProviderError("cert endpoint down")

        errors = []

        def call(fn):
            try:
                prov._single_flight_creds(fn)
            except vpn_providers.VpnProviderError as exc:
                errors.append(str(exc))

        leader = threading.Thread(target=call, args=(leader_fetch,))
        leader.start()
        self.assertTrue(started.wait(5))
        follower = threading.Thread(
            target=call, args=(lambda: self.fail("follower must not fetch"),)
        )
        follower.start()
        time.sleep(0.05)
        release.set()
        leader.join(5)
        follower.join(5)
        self.assertEqual(errors, ["cert endpoint down"] * 2)
        self.assertIsNone(prov._creds_flight)
        self.assertEqual(prov._single_flight_creds(lambda: ("a", "b", "c")), ("a", "b", "c"))

    def test_coopvpn_service_and_gateways_are_fetched_in_parallel(self):
        barrier = threading.Barrier(2, timeout=5)
        svc = json.dumps({"locations": {"nyc": {"country_code": "US", "name": "New York"}}})
        gws = json.dumps([
            {"type": "openvpn", "location": "nyc", "ip_addr": "10.1.1.1", "port": 1194, "transport": "udp"}
        ])

        def fetcher(url, timeout):
            barrier.wait()
            if url == vpn_providers.COOPVPN_SERVICE_URL:
                return svc
            if url == vpn_providers.COOPVPN_GATEWAYS_URL:
                return gws
            raise AssertionError(url)

        with tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.CoopVpnProvider(cache_dir=tmp, fetcher=fetcher)
            servers = prov.fetch_servers(country="US")
        self.assertEqual([s.ip for s in servers], ["10.1.1.1"])
