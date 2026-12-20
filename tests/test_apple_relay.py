"""Apple Network Relay: .mobileconfig, gateway relay state, HTTP routes, PWA.

The gateway runs on a fake command runner, so ``freevpn-relay`` is never
spawned; the HTTP tests use a real web app on 127.0.0.1. The Go relay itself
is tested in ``relay/main_test.go``.
"""

from __future__ import annotations

import base64
import contextlib
import http.client
import io
import json
import os
import plistlib
import re
import stat
import tempfile
import threading
import unittest
import urllib.parse
from email.message import Message
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from unittest import mock

from us_proxy import linux_gateway, mobileconfig, web_app
from us_proxy.web_routes import load_routes

from test_gateway_devices import connect as connect_gateway
from test_gateway_devices import make_gateway

TOKEN = "relay-test-token"
RELAY_HOST = "ruinedserver.tail9a26c0.ts.net"
WEB_UI = Path(web_app.WEB_UI_DIR)
STATIC = WEB_UI / "static"


def _profile(data: bytes) -> Dict[str, Any]:
    return plistlib.loads(data)


def _relay_payload(data: bytes) -> Dict[str, Any]:
    content = _profile(data)["PayloadContent"]
    assert len(content) == 1
    return content[0]


def _make_certs(tmp: str) -> Tuple[Path, Path]:
    cert, key = Path(tmp) / "certs" / "relay.crt", Path(tmp) / "certs" / "relay.key"
    cert.parent.mkdir(parents=True, exist_ok=True)
    cert.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    key.write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")
    return cert, key


def _relay_gateway(tmp: str, *, certs: bool = True, **kwargs: Any):
    if certs:
        cert, key = _make_certs(tmp)
    else:
        cert, key = Path(tmp) / "missing.crt", Path(tmp) / "missing.key"
    kwargs.setdefault("relay_host", RELAY_HOST)
    return make_gateway(tmp, relay_cert=cert, relay_key_file=key, **kwargs)


# -- .mobileconfig -------------------------------------------------------------


class TestMobileconfig(unittest.TestCase):
    KEY = "k" * 32

    def build(self, **kwargs: Any) -> bytes:
        kwargs.setdefault("relay_host", RELAY_HOST)
        kwargs.setdefault("relay_key", self.KEY)
        return mobileconfig.build_apple_relay_mobileconfig(**kwargs)

    def test_top_level_profile(self):
        data = self.build()
        self.assertTrue(data.startswith(b"<?xml"))
        prof = _profile(data)
        self.assertEqual(prof["PayloadType"], "Configuration")
        self.assertEqual(prof["PayloadVersion"], 1)
        self.assertEqual(prof["PayloadIdentifier"], "com.freevpn.relay.profile")
        self.assertEqual(prof["PayloadDisplayName"], "FreeVPN")
        self.assertEqual(prof["PayloadOrganization"], "FreeVPN")
        self.assertIn("HTTPS/2", prof["PayloadDescription"])
        self.assertIn("Settings", prof["PayloadDescription"])

    def test_relay_payload(self):
        payload = _relay_payload(self.build(excluded_domains=["freevpn.labyrinth.buzz"]))
        self.assertEqual(payload["PayloadType"], "com.apple.relay.managed")
        self.assertEqual(payload["PayloadVersion"], 1)
        self.assertEqual(payload["PayloadIdentifier"], "com.freevpn.relay.managed")
        self.assertIs(payload["UIToggleEnabled"], True)
        self.assertIs(payload["AllowDNSFailover"], True)
        self.assertNotIn("MatchDomains", payload)  # all domains go via the relay
        self.assertEqual(
            payload["ExcludedDomains"],
            sorted({"freevpn.labyrinth.buzz", RELAY_HOST, *mobileconfig.DEFAULT_EXCLUDED_DOMAINS}),
        )
        # Destinations freevpn-relay refuses or cannot serve stay direct.
        for domain in ("local", "lan", "home.arpa", "internal", "captive.apple.com", "ts.net"):
            self.assertIn(domain, payload["ExcludedDomains"])
        (relay,) = payload["Relays"]
        self.assertEqual(relay["HTTP2RelayURL"], f"https://{RELAY_HOST}/")
        headers = relay["AdditionalHTTPHeaderFields"]
        self.assertEqual(headers["X-FreeVPN-Relay-Key"], self.KEY)
        scheme, encoded = headers["Proxy-Authorization"].split(" ", 1)
        self.assertEqual(scheme, "Basic")
        self.assertEqual(base64.b64decode(encoded).decode(), f"freevpn:{self.KEY}")

    def test_custom_port_in_relay_url(self):
        relay = _relay_payload(self.build(relay_port=8443))["Relays"][0]
        self.assertEqual(relay["HTTP2RelayURL"], f"https://{RELAY_HOST}:8443/")
        with self.assertRaises(ValueError):
            self.build(relay_port=70000)

    def test_uuids_are_deterministic_per_host(self):
        a, b = _profile(self.build()), _profile(self.build(relay_key="z" * 32))
        self.assertEqual(a["PayloadUUID"], b["PayloadUUID"])
        self.assertEqual(a["PayloadContent"][0]["PayloadUUID"], b["PayloadContent"][0]["PayloadUUID"])
        self.assertNotEqual(a["PayloadUUID"], a["PayloadContent"][0]["PayloadUUID"])
        other = _profile(self.build(relay_host="other.example.com"))
        self.assertNotEqual(a["PayloadUUID"], other["PayloadUUID"])
        # Upper-case UUID strings, as Apple tooling writes them.
        self.assertRegex(a["PayloadUUID"], r"^[0-9A-F]{8}-[0-9A-F]{4}-5[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$")

    def test_excluded_domains_deduplicated_and_cleaned(self):
        payload = _relay_payload(
            self.build(excluded_domains=["Freevpn.Labyrinth.Buzz.", "freevpn.labyrinth.buzz", "", RELAY_HOST])
        )
        self.assertEqual(payload["ExcludedDomains"].count("freevpn.labyrinth.buzz"), 1)
        self.assertEqual(payload["ExcludedDomains"].count(RELAY_HOST), 1)

    def test_host_is_normalized(self):
        relay = _relay_payload(self.build(relay_host="  RuinedServer.Tail9a26c0.TS.net. "))["Relays"][0]
        self.assertEqual(relay["HTTP2RelayURL"], f"https://{RELAY_HOST}/")

    def test_rejects_injected_hosts(self):
        for bad in (
            "",
            "https://evil.com",
            "evil.com/path",
            "evil.com:443",
            "user@evil.com",
            "a b.com",
            "evil.com\nX: y",
            "-bad.com",
            "bad-.com",
            "evil.com?x=1",
            "[::1]",
            "::1",
            "a" * 64 + ".com",
        ):
            with self.subTest(host=bad), self.assertRaises(ValueError):
                self.build(relay_host=bad)
        with self.assertRaises(ValueError):
            self.build(excluded_domains=["evil.com/path"])

    def test_rejects_bad_keys(self):
        for bad in ("", "   ", "abc\r\nX-Evil: 1", "has space", "tab\tkey"):
            with self.subTest(key=bad), self.assertRaises(ValueError):
                self.build(relay_key=bad)

    def test_lan_router_and_captive_names_stay_direct(self):
        # These resolve to LAN addresses (or are captive checks) that
        # freevpn-relay refuses with 403/502, so iOS must go direct.
        excluded = _relay_payload(self.build())["ExcludedDomains"]
        for domain in (
            "home", "corp", "intranet", "localnet", "private", "connectivitycheck.gstatic.com",
            "plex.direct", "fritz.box", "router.asus.com", "tplinkwifi.net", "mywifiext.net",
        ):
            self.assertIn(domain, excluded)
            self.assertEqual(mobileconfig.clean_hostname(domain, allow_ip=False), domain)
        self.assertEqual(len(set(mobileconfig.DEFAULT_EXCLUDED_DOMAINS)), len(mobileconfig.DEFAULT_EXCLUDED_DOMAINS))

    def test_ip_literals_never_listed_as_excluded_domains(self):
        payload = _relay_payload(self.build(relay_host="203.0.113.9"))
        self.assertEqual(payload["Relays"][0]["HTTP2RelayURL"], "https://203.0.113.9/")
        self.assertEqual(payload["ExcludedDomains"], sorted(mobileconfig.DEFAULT_EXCLUDED_DOMAINS))
        with self.assertRaises(ValueError):
            self.build(excluded_domains=["192.168.1.5"])

    def test_profile_version_header(self):
        # v2 profiles tell freevpn-relay (and the gateway) which version is installed.
        self.assertEqual(mobileconfig.PROFILE_VERSION, 2)
        self.assertEqual(mobileconfig.PROFILE_VERSION_HEADER, "X-FreeVPN-Profile-Version")
        self.assertIn("PROFILE_VERSION", mobileconfig.__all__)
        self.assertIn("PROFILE_VERSION_HEADER", mobileconfig.__all__)
        data = self.build()
        headers = _relay_payload(data)["Relays"][0]["AdditionalHTTPHeaderFields"]
        self.assertEqual(headers["X-FreeVPN-Profile-Version"], "2")
        self.assertIn(b"<key>X-FreeVPN-Profile-Version</key>", data)
        self.assertIn(b"<string>2</string>", data)

    def test_v2_profile_replaces_v1_in_place(self):
        # Same identifiers and UUIDs as every earlier profile for this host, so
        # iOS/macOS replace the installed one instead of adding a second relay.
        prof = _profile(self.build())
        payload = prof["PayloadContent"][0]
        self.assertEqual(prof["PayloadIdentifier"], mobileconfig.PROFILE_IDENTIFIER)
        self.assertEqual(payload["PayloadIdentifier"], mobileconfig.RELAY_PAYLOAD_IDENTIFIER)
        self.assertEqual(prof["PayloadUUID"], mobileconfig._payload_uuid(RELAY_HOST, "profile"))
        self.assertEqual(payload["PayloadUUID"], mobileconfig._payload_uuid(RELAY_HOST, "relay"))

    def test_display_name_is_escaped(self):
        data = self.build(display_name='Free <VPN> & "Co"')
        self.assertNotIn(b"<VPN>", data)
        self.assertEqual(_profile(data)["PayloadDisplayName"], 'Free <VPN> & "Co"')


# -- gateway ------------------------------------------------------------------


class RelayGatewayTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name


class TestRelayGateway(RelayGatewayTestCase):
    def test_relay_key_created_private_and_persisted(self):
        gw, _ = _relay_gateway(self.tmp)
        key = gw.ensure_relay_key()
        self.assertGreaterEqual(len(key), 32)
        path = Path(self.tmp) / "tunnel" / "relay_key"
        self.assertEqual(path.read_text().strip(), key)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        gw2, _ = _relay_gateway(self.tmp)
        self.assertEqual(gw2.ensure_relay_key(), key)
        # The relay key is separate from the Quick Tunnel profile key.
        self.assertNotEqual(key, gw._ensure_tunnel_secrets()[1])

    def test_short_relay_key_is_replaced(self):
        path = Path(self.tmp) / "tunnel" / "relay_key"
        path.parent.mkdir(parents=True)
        path.write_text("short\n")
        gw, _ = _relay_gateway(self.tmp)
        self.assertGreaterEqual(len(gw.ensure_relay_key()), 32)

    def test_disabled_by_default(self):
        gw, _ = make_gateway(self.tmp)
        gw.bootstrap()
        st = gw.status()
        self.assertFalse(st["relay_enabled"])
        self.assertFalse(st["relay_ready"])
        self.assertFalse((Path(self.tmp) / "tunnel" / "relay_key").exists())
        with self.assertRaises(LookupError):
            gw.render_apple_relay_mobileconfig()

    def test_enabled_but_not_ready_without_certificate(self):
        gw, _ = _relay_gateway(self.tmp, certs=False)
        gw.bootstrap()
        st = gw.status()
        self.assertTrue(st["relay_enabled"])
        self.assertFalse(st["relay_ready"])

    def test_ready_with_certificate(self):
        gw, _ = _relay_gateway(self.tmp)
        gw.bootstrap()
        self.assertTrue(gw.status()["relay_ready"])
        cfg = gw.render_tunnel_client_config("https://freevpn.example.com")
        self.assertTrue(cfg["relay_enabled"])
        self.assertTrue(cfg["relay_ready"])
        with mock.patch.object(gw, "connect_async"):
            prepared = gw.prepare_phone("https://freevpn.example.com", connect=False)
        self.assertTrue(prepared["relay_enabled"])
        self.assertTrue(prepared["status"]["relay_ready"])

    def test_relay_host_env_style_values(self):
        clean = linux_gateway._clean_relay_host
        self.assertEqual(clean(f"https://{RELAY_HOST}/"), RELAY_HOST)
        self.assertEqual(clean(f" {RELAY_HOST.upper()}. "), RELAY_HOST)
        self.assertEqual(clean(""), "")
        with mock.patch("builtins.print"):
            self.assertEqual(clean("not a host"), "")

    def test_relay_command_keeps_secrets_out_of_argv(self):
        gw, _ = _relay_gateway(self.tmp, relay_listen_port=9443, web_port=8899)
        key = gw.ensure_relay_key()
        _uuid, profile_key = gw._ensure_tunnel_secrets()
        argv = gw._relay_command("/usr/local/bin/freevpn-relay")
        joined = " ".join(argv)
        self.assertNotIn(key, joined)
        self.assertNotIn(profile_key, joined)
        opts = dict(zip(argv[1::2], argv[2::2]))
        self.assertEqual(opts["--listen"], "0.0.0.0:9443")
        self.assertEqual(opts["--fwmark"], "0x100")
        self.assertEqual(opts["--key-file"], str(Path(self.tmp) / "tunnel" / "relay_key"))
        self.assertEqual(opts["--notify-url"], "http://127.0.0.1:8899/api/relay/event")
        # The relay gets its own internal secret, never the key phones carry.
        self.assertEqual(opts["--notify-secret-file"], str(Path(self.tmp) / "tunnel" / "relay_notify_key"))
        self.assertTrue(opts["--cert"].endswith("relay.crt"))
        self.assertTrue(opts["--key"].endswith("relay.key"))

    def test_relay_config_payload(self):
        gw, _ = _relay_gateway(self.tmp, public_url="https://freevpn.labyrinth.buzz")
        gw.bootstrap()
        cfg = gw.relay_config("https://freevpn.labyrinth.buzz")
        _uuid, profile_key = gw._ensure_tunnel_secrets()
        self.assertTrue(cfg["ok"] and cfg["enabled"] and cfg["ready"])
        self.assertEqual(cfg["host"], RELAY_HOST)
        self.assertEqual(cfg["port"], 443)
        self.assertEqual(cfg["relay_url"], f"https://{RELAY_HOST}/")
        self.assertEqual(
            cfg["mobileconfig_url"],
            "https://freevpn.labyrinth.buzz/api/relay/apple.mobileconfig?key=" + urllib.parse.quote(profile_key),
        )
        self.assertIn("freevpn.labyrinth.buzz", cfg["excluded_domains"])
        self.assertIn(RELAY_HOST, cfg["excluded_domains"])

    def test_mobileconfig_excludes_pwa_hosts(self):
        gw, _ = _relay_gateway(self.tmp, public_url="https://freevpn.labyrinth.buzz")
        data = gw.render_apple_relay_mobileconfig("http://gateway.lan:8787", "http://192.168.1.5:8787")
        excluded = _relay_payload(data)["ExcludedDomains"]
        self.assertEqual(
            excluded,
            sorted({"freevpn.labyrinth.buzz", "gateway.lan", RELAY_HOST, *mobileconfig.DEFAULT_EXCLUDED_DOMAINS}),
        )
        relay = _relay_payload(data)["Relays"][0]
        self.assertEqual(relay["AdditionalHTTPHeaderFields"]["X-FreeVPN-Relay-Key"], gw.ensure_relay_key())

    def test_close_stops_relay_process(self):
        gw, _ = _relay_gateway(self.tmp)
        proc = mock.Mock()
        proc.poll.return_value = None
        gw._relay_proc = proc
        gw.close()
        proc.terminate.assert_called_once()
        self.assertIsNone(gw._relay_proc)


class TestRelayEvents(RelayGatewayTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.gw, _ = _relay_gateway(self.tmp, enable_phone_auto_connect=True)
        patcher = mock.patch.object(self.gw, "connect", return_value={"ok": True})
        self.connect = patcher.start()
        self.addCleanup(patcher.stop)

    def _settle(self) -> None:
        for thread in (self.gw._phone_ac_thread, self.gw._async_thread):
            if thread is not None:
                thread.join(5)

    def test_connect_triggers_auto_connect_on_client(self):
        self.gw._state["country"] = "JP"
        self.gw.record_relay_event("connect")
        self._settle()
        self.connect.assert_called_once_with(country="JP", provider=None, _automatic=True)
        self.assertTrue(self.gw.tunnel_stats()["tunnel_connected"])

    def test_auto_connect_respects_setting(self):
        self.gw.update_schedule({"auto_connect_on_client": False})
        self.gw.record_relay_event("connect")
        self._settle()
        self.connect.assert_not_called()

    def test_activity_and_disconnect(self):
        self.gw.record_relay_event("connect")
        self.gw.record_relay_event("activity", rx=100, tx=250)
        self.gw.record_relay_event("disconnect", rx=5, tx=7)
        stats = self.gw.tunnel_stats()
        self.assertEqual(stats["tunnel_active_conns"], 0)
        self.assertEqual(stats["tunnel_total_conns"], 1)
        self.assertEqual((stats["tunnel_rx_bytes"], stats["tunnel_tx_bytes"]), (105, 257))

    def test_bad_events_rejected(self):
        # json.loads also yields floats, Infinity and NaN; int(inf) would raise
        # OverflowError out of the handler thread.
        for event, rx in (("hack", 0), ("", 0), ("activity", "lots"), ("activity", True), ("activity", 1.5),
                          ("activity", 1e300), ("activity", float("inf")), ("activity", float("nan")),
                          ("activity", "7"), ("activity", [7])):
            with self.subTest(event=event, rx=rx), self.assertRaises(ValueError):
                self.gw.record_relay_event(event, rx=rx)
        self.assertEqual(self.gw.tunnel_stats()["tunnel_rx_bytes"], 0)
        # Negative counters never subtract; absurd ones are capped; None is zero.
        self.gw.record_relay_event("activity", rx=-50, tx=-1)
        self.assertEqual(self.gw.tunnel_stats()["tunnel_rx_bytes"], 0)
        self.gw.record_relay_event("activity", rx=10**40, tx=None)
        stats = self.gw.tunnel_stats()
        self.assertEqual((stats["tunnel_rx_bytes"], stats["tunnel_tx_bytes"]), (linux_gateway.RELAY_COUNTER_MAX, 0))
        self.assertEqual(linux_gateway.RELAY_COUNTER_MAX, 2**53)


class TestRelayProfileVersion(RelayGatewayTestCase):
    """Profile versions reported by freevpn-relay and the setup version the PWA enforces."""

    def gateway(self, **kwargs: Any):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FREEVPN_SETUP_VERSION", None)
            os.environ.pop("FREEVPN_MIN_RELAY_PROFILE_VERSION", None)
            gw, _ = _relay_gateway(self.tmp, **kwargs)
        gw.bootstrap()
        return gw

    def test_setup_version_follows_profile_version(self):
        self.assertEqual(linux_gateway.SETUP_VERSION, mobileconfig.PROFILE_VERSION)
        self.assertIn("SETUP_VERSION", linux_gateway.__all__)

    def test_status_exposes_versions(self):
        from us_proxy import __version__

        st = self.gateway().status()
        self.assertEqual(st["setup_version"], 2)
        self.assertEqual(st["relay_profile_version"], 2)
        self.assertIs(st["relay_profile_outdated"], False)
        self.assertEqual(st["app_version"], __version__)

    def test_relay_config_exposes_versions(self):
        cfg = self.gateway(public_url="https://freevpn.labyrinth.buzz").relay_config()
        self.assertEqual(cfg["setup_version"], 2)
        self.assertEqual(cfg["profile_version"], 2)

    def test_outdated_profile_flagged_then_cleared(self):
        gw = self.gateway()
        gw.record_relay_event("connect", profile_version=1)
        self.assertIs(gw.status()["relay_profile_outdated"], True)
        self.assertEqual(gw._relay_last_profile_version, 1)
        gw.record_relay_event("disconnect")  # no version: leaves the flag alone
        self.assertIs(gw.status()["relay_profile_outdated"], True)
        gw.record_relay_event("connect", profile_version=2)
        self.assertIs(gw.status()["relay_profile_outdated"], False)
        self.assertEqual(gw._relay_last_profile_version, 2)
        gw.record_relay_event("connect", profile_version=3)  # newer than this gateway: fine
        self.assertIs(gw.status()["relay_profile_outdated"], False)

    def test_events_without_version_never_flag(self):
        gw = self.gateway()
        gw.record_relay_event("connect")
        gw.record_relay_event("activity", 10, 20)
        self.assertIs(gw.status()["relay_profile_outdated"], False)
        self.assertEqual(gw._relay_last_profile_version, 0)

    def test_refused_outdated_connect_is_not_a_connection(self):
        # freevpn-relay --min-profile-version reports a refused CONNECT as a
        # byte-less activity event: flag it, but no phone is connected.
        gw = self.gateway()
        gw.record_relay_event("activity", 0, 0, profile_version=1)
        st = gw.status()
        self.assertIs(st["relay_profile_outdated"], True)
        self.assertEqual(st["tunnel_total_conns"], 0)
        self.assertEqual(st["tunnel_active_conns"], 0)
        self.assertFalse(st["tunnel_connected"])
        self.assertIsNone(st["tunnel_last_activity"])

    def test_outdated_flag_needs_relay_enabled(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FREEVPN_SETUP_VERSION", None)
            gw, _ = make_gateway(self.tmp)
        gw.bootstrap()
        gw.record_relay_event("connect", profile_version=1)
        self.assertIs(gw.status()["relay_profile_outdated"], False)

    def test_invalid_profile_version_rejected(self):
        gw = self.gateway()
        for bad in (0, -1, 10001, True, False, 1.0, 2.5, "2", [2], float("inf")):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                gw.record_relay_event("connect", profile_version=bad)
        st = gw.status()
        self.assertIs(st["relay_profile_outdated"], False)
        self.assertEqual(st["tunnel_total_conns"], 0)
        gw.record_relay_event("connect", profile_version=10000)  # the cap itself is fine

    def test_setup_version_env_and_argument(self):
        cases = (
            ({"FREEVPN_SETUP_VERSION": "5"}, None, 5),
            ({"FREEVPN_SETUP_VERSION": " 3 "}, None, 3),
            ({"FREEVPN_SETUP_VERSION": "1"}, None, 2),  # never below the profile version
            ({"FREEVPN_SETUP_VERSION": "0"}, None, 2),
            ({"FREEVPN_SETUP_VERSION": "-4"}, None, 2),
            ({"FREEVPN_SETUP_VERSION": "abc"}, None, 2),
            ({"FREEVPN_SETUP_VERSION": ""}, None, 2),
            ({}, None, 2),
            ({"FREEVPN_SETUP_VERSION": "9"}, 4, 4),  # the argument wins
            ({}, 1, 2),
        )
        for env, arg, want in cases:
            with self.subTest(env=env, arg=arg), mock.patch.dict(os.environ, env, clear=False), \
                    mock.patch("builtins.print"):
                if "FREEVPN_SETUP_VERSION" not in env:
                    os.environ.pop("FREEVPN_SETUP_VERSION", None)
                kwargs = {} if arg is None else {"setup_version": arg}
                gw, _ = _relay_gateway(tempfile.mkdtemp(dir=self.tmp), **kwargs)
                self.assertEqual(gw.setup_version, want)
                self.assertEqual(gw.status()["setup_version"], want)

    def test_min_relay_profile_version_env_and_argument(self):
        cases = (
            ({}, None, 0),
            ({"FREEVPN_MIN_RELAY_PROFILE_VERSION": "2"}, None, 2),
            ({"FREEVPN_MIN_RELAY_PROFILE_VERSION": "0"}, None, 0),
            ({"FREEVPN_MIN_RELAY_PROFILE_VERSION": "-1"}, None, 0),
            ({"FREEVPN_MIN_RELAY_PROFILE_VERSION": "two"}, None, 0),
            ({"FREEVPN_MIN_RELAY_PROFILE_VERSION": "2"}, 0, 0),  # the argument wins
            ({}, 3, 3),
        )
        for env, arg, want in cases:
            with self.subTest(env=env, arg=arg), mock.patch.dict(os.environ, env, clear=False), \
                    mock.patch("builtins.print"):
                if "FREEVPN_MIN_RELAY_PROFILE_VERSION" not in env:
                    os.environ.pop("FREEVPN_MIN_RELAY_PROFILE_VERSION", None)
                kwargs = {} if arg is None else {"min_relay_profile_version": arg}
                gw, _ = _relay_gateway(tempfile.mkdtemp(dir=self.tmp), **kwargs)
                self.assertEqual(gw.min_relay_profile_version, want)
                argv = gw._relay_command("/usr/local/bin/freevpn-relay")
                if want:
                    i = argv.index("--min-profile-version")
                    self.assertEqual(argv[i + 1], str(want))
                else:
                    self.assertNotIn("--min-profile-version", argv)


class TestRelayRespectsUserDisconnect(RelayGatewayTestCase):
    """An iOS relay profile keeps sending CONNECTs after the user turns the VPN off.

    Those must never re-enable the VPN (and arm the kill switch) on their own:
    only an explicit connect lifts the block, and it survives a restart.
    """

    def setUp(self) -> None:
        super().setUp()
        self.gw = self._gateway()
        self.gw.bootstrap()
        connect_gateway(self.gw)

    def _gateway(self):
        gw, _ = _relay_gateway(self.tmp, enable_phone_auto_connect=True)
        return gw

    def _disconnect(self, gw=None, *, use_async: bool = False) -> None:
        gw = gw or self.gw
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
            if use_async:
                gw.disconnect_async(delay=0)
                for thread in threading.enumerate():
                    if thread.name == "freevpn-disconnect":
                        thread.join(5)
            else:
                gw.disconnect()
        self.assertFalse(gw.status()["disconnecting"])

    def _relay_arrival_after_hold(self, gw) -> mock.Mock:
        """A relay CONNECT long after the disconnect, with the tunnel quiet."""
        while gw._tunnel_active_conns:
            gw.record_tunnel_disconnect()
        gw._tunnel_last_activity = 0.0
        gw._last_user_disconnect_at -= linux_gateway.PHONE_AUTOCONNECT_HOLD + 1
        with mock.patch.object(gw, "connect", return_value={"ok": True}) as conn:
            gw.record_relay_event("connect")
            for thread in (gw._phone_ac_thread, gw._async_thread):
                if thread is not None:
                    thread.join(5)
        return conn

    def test_relay_connect_after_disconnect_does_not_auto_connect(self):
        self._disconnect()
        self.assertTrue(self.gw._relay_auto_connect_blocked)
        conn = self._relay_arrival_after_hold(self.gw)
        conn.assert_not_called()
        self.assertTrue(self.gw._user_disconnected)
        self.assertFalse(self.gw.status()["connecting"])

    def test_relay_connect_after_disconnect_async_does_not_auto_connect(self):
        self._disconnect(use_async=True)
        self.assertTrue(self.gw._relay_auto_connect_blocked)
        self._relay_arrival_after_hold(self.gw).assert_not_called()
        self.assertTrue(self.gw._user_disconnected)

    def test_quick_tunnel_arrival_is_unaffected(self):
        # A phone turning its Hiddify tunnel on is an explicit act: it still
        # auto-connects once the cooldown has passed.
        self._disconnect()
        self.gw._last_user_disconnect_at -= linux_gateway.PHONE_AUTOCONNECT_HOLD + 1
        self.gw._tunnel_last_activity = 0.0
        with mock.patch.object(self.gw, "connect", return_value={"ok": True}) as conn:
            self.gw.record_tunnel_connect()
            self.gw._phone_ac_thread.join(5)
            self.gw._async_thread.join(5)
        conn.assert_called_once_with(country="US", provider=None, _automatic=True)

    def test_block_survives_restart(self):
        self._disconnect()
        saved = json.loads(self.gw.state_file.read_text(encoding="utf-8"))
        self.assertIs(saved["relay_auto_connect_blocked"], True)
        restarted = self._gateway()
        self.assertTrue(restarted._relay_auto_connect_blocked)
        # Fresh process: no disconnect timestamp, so no cooldown either.
        self.assertEqual(restarted._last_user_disconnect_at, 0.0)
        self._relay_arrival_after_hold(restarted).assert_not_called()

    def test_state_without_the_key_follows_user_disconnected(self):
        for user_disconnected, blocked in ((True, True), (False, False), (None, False)):
            with self.subTest(user_disconnected=user_disconnected):
                raw = {"killswitch": True}
                if user_disconnected is not None:
                    raw["user_disconnected"] = user_disconnected
                self.gw.state_file.write_text(json.dumps(raw), encoding="utf-8")
                self.assertIs(self._gateway()._relay_auto_connect_blocked, blocked)

    def test_explicit_connect_clears_the_block(self):
        self._disconnect()
        with mock.patch.object(linux_gateway.vpn_providers, "fetch_all_servers", return_value=([], {})), \
                mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
            self.gw.connect(country="US")
        self.assertFalse(self.gw._relay_auto_connect_blocked)
        saved = json.loads(self.gw.state_file.read_text(encoding="utf-8"))
        self.assertIs(saved["relay_auto_connect_blocked"], False)
        conn = self._relay_arrival_after_hold(self.gw)
        conn.assert_called_once_with(country="US", provider=None, _automatic=True)

    def test_only_explicit_connects_clear_the_block(self):
        self._disconnect()
        with mock.patch.object(self.gw, "connect", return_value={}):
            for kwargs in ({"_automatic": True}, {"_resume": True}):
                with self.subTest(**kwargs):
                    self.gw.connect_async(country="US", **kwargs)
                    self.gw._async_thread.join(5)
                    self.assertTrue(self.gw._relay_auto_connect_blocked)
            self.gw.connect_async(country="US")
            self.gw._async_thread.join(5)
        self.assertFalse(self.gw._relay_auto_connect_blocked)

    def test_prepare_phone_clears_the_block(self):
        self._disconnect()
        with mock.patch.object(self.gw, "connect_async", return_value={}):
            self.gw.prepare_phone(connect=False)
            self.assertTrue(self.gw._relay_auto_connect_blocked)
            self.assertEqual(self.gw.prepare_phone(connect=True)["vpn"], "starting")
        self.assertFalse(self.gw._relay_auto_connect_blocked)


class TestPhoneDirectActive(RelayGatewayTestCase):
    """``phone_direct_active``: a phone going out eth0 while the VPN is off."""

    def setUp(self) -> None:
        super().setUp()
        self.gw, _ = _relay_gateway(self.tmp)
        self.gw.bootstrap()

    def direct(self) -> bool:
        return self.gw.status()["phone_direct_active"]

    def _disconnect_closing_tunnels(self) -> None:
        """Disconnect while a phone is on the relay; SIGHUP then closes its tunnel."""
        connect_gateway(self.gw)
        self.gw.record_relay_event("connect")
        self.gw.record_relay_event("activity", rx=500, tx=5000)
        self.assertFalse(self.direct())  # the VPN is on
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
            self.gw.disconnect()
        # freevpn-relay flushes the closed tunnel's last bytes, then reports it.
        self.gw.record_relay_event("activity", rx=10, tx=20)
        self.gw.record_relay_event("disconnect")

    def _later(self) -> None:
        """Move everything recorded so far back past DIRECT_TRAFFIC_GRACE."""
        shift = linux_gateway.DIRECT_TRAFFIC_GRACE + 1
        self.gw._last_user_disconnect_at -= shift
        self.gw._tunnel_last_traffic_at -= shift
        self.gw._tunnel_last_activity -= shift

    def test_fresh_gateway_is_not_direct(self):
        self.assertFalse(self.direct())

    def test_no_false_positive_right_after_disconnect(self):
        self._disconnect_closing_tunnels()
        st = self.gw.status()
        self.assertFalse(st["phone_direct_active"])
        # tunnel_connected keeps its old meaning for older UIs.
        self.assertTrue(st["tunnel_connected"])
        self.assertEqual(st["tunnel_active_conns"], 0)

    def test_open_tunnel_while_off_is_direct(self):
        self._disconnect_closing_tunnels()
        self._later()
        self.assertFalse(self.direct())
        self.gw.record_relay_event("connect")
        self.assertTrue(self.direct())
        self.gw.record_relay_event("disconnect")
        # The reconnect itself counts as traffic: still direct for a while.
        self.assertTrue(self.direct())

    def test_traffic_after_disconnect_is_direct_then_expires(self):
        self._disconnect_closing_tunnels()
        self._later()
        self.gw.record_tunnel_activity(100, 200)
        self.assertTrue(self.direct())
        self.gw._tunnel_last_traffic_at -= linux_gateway.DIRECT_TRAFFIC_WINDOW + 0.5
        self.assertFalse(self.direct())
        # tunnel_connected would still say True for up to 120 s.
        self.assertTrue(self.gw.status()["tunnel_connected"])

    def test_empty_activity_and_closes_are_not_traffic(self):
        self._disconnect_closing_tunnels()
        self._later()
        self.gw.record_tunnel_activity(0, 0)
        self.gw.record_tunnel_disconnect()
        self.assertFalse(self.direct())

    def test_vpn_running_or_kill_switch_closed_is_not_direct(self):
        connect_gateway(self.gw)
        self.gw.record_relay_event("connect")
        self.assertFalse(self.direct())
        # VPN dropped with the kill switch armed: the phone is blocked, not direct.
        with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
            st = self.gw.status()
        self.assertFalse(st["running"])
        self.assertFalse(self.gw._user_disconnected)
        self.assertFalse(st["phone_direct_active"])


# -- HTTP ---------------------------------------------------------------------


class _RelayServer:
    def __init__(self, tmp: str, **kwargs: Any) -> None:
        self.gw, _ = _relay_gateway(tmp, **kwargs)
        self.gw.bootstrap()
        self.srv = web_app.create_server(self.gw, host="127.0.0.1", port=0, auth_token=TOKEN)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(
            target=self.srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self.thread.start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(5)

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Message, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            data = json.dumps(body).encode() if body is not None else None
            hdrs = dict(headers or {})
            if data is not None:
                hdrs.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            return resp.status, resp.headers, resp.read()
        finally:
            conn.close()

    def profile_key(self) -> str:
        return self.gw._ensure_tunnel_secrets()[1]

    def relay_notify_key(self) -> str:
        """The secret ``/api/relay/event`` wants: the relay's own notify key on
        gateways that hand one to freevpn-relay, else the profile key."""
        gw = self.gw
        if not hasattr(gw, "verify_relay_notify_key"):
            return self.profile_key()
        for name in ("ensure_relay_notify_key", "relay_notify_key", "_ensure_relay_notify_key"):
            fn = getattr(gw, name, None)
            if callable(fn):
                return str(fn())
        return (Path(gw.tunnel_dir) / "relay_notify_key").read_text(encoding="utf-8").strip()


class RelayHttpTestCase(unittest.TestCase):
    server_kwargs: Dict[str, Any] = {}

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.server = _RelayServer(self._tmp.name, **self.server_kwargs)
        self.addCleanup(self.server.close)

    def bearer(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {TOKEN}"}


class TestRelayConfigRoute(RelayHttpTestCase):
    server_kwargs = {"public_url": "https://freevpn.labyrinth.buzz"}

    def test_registered_as_extension_route(self):
        get_routes, _post = load_routes()
        self.assertIn("/api/relay/config", get_routes)

    def test_requires_bearer_token(self):
        status, _h, _b = self.server.request("GET", "/api/relay/config")
        self.assertEqual(status, 401)
        key = self.server.profile_key()
        status, _h, _b = self.server.request("GET", f"/api/relay/config?key={key}")
        self.assertEqual(status, 401)

    def test_config(self):
        status, _h, raw = self.server.request("GET", "/api/relay/config", headers=self.bearer())
        self.assertEqual(status, 200)
        cfg = json.loads(raw)
        self.assertEqual(
            sorted(cfg),
            sorted(["ok", "enabled", "ready", "host", "port", "relay_url", "mobileconfig_url", "excluded_domains",
                    "setup_version", "profile_version"]),
        )
        self.assertEqual((cfg["setup_version"], cfg["profile_version"]), (2, 2))
        self.assertTrue(cfg["enabled"] and cfg["ready"])
        self.assertTrue(cfg["mobileconfig_url"].startswith("https://freevpn.labyrinth.buzz/api/relay/apple.mobileconfig?key="))

    def test_status_reports_relay(self):
        status, _h, raw = self.server.request("GET", "/api/status", headers=self.bearer())
        st = json.loads(raw)
        self.assertEqual(status, 200)
        self.assertTrue(st["relay_enabled"])
        self.assertTrue(st["relay_ready"])
        self.assertEqual(st["setup_version"], 2)
        self.assertEqual(st["relay_profile_version"], 2)
        self.assertIs(st["relay_profile_outdated"], False)


class TestInstallRoute(RelayHttpTestCase):
    server_kwargs = {"public_url": "https://freevpn.labyrinth.buzz"}

    def test_install_page_is_public_html(self):
        # The page holds no secrets; the profile link it receives carries the key.
        for path in ("/install", "/install/", "/install?os=ios&p=%2Fapi%2Frelay%2Fapple.mobileconfig"):
            with self.subTest(path=path):
                status, headers, raw = self.server.request("GET", path)
                self.assertEqual(status, 200)
                self.assertIn("text/html", headers.get("Content-Type", ""))
                self.assertIn(b"/static/install.js", raw)
        status, headers, raw = self.server.request("GET", "/static/install.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers.get("Content-Type", ""))
        self.assertIn(b"PROFILE_PATH", raw)


class TestMobileconfigRoute(RelayHttpTestCase):
    server_kwargs = {"public_url": "https://freevpn.labyrinth.buzz"}
    PATH = "/api/relay/apple.mobileconfig"

    def test_rejects_missing_or_wrong_credentials(self):
        for path, headers in (
            (self.PATH, {}),
            (self.PATH + "?key=wrong-key-wrong-key", {}),
            (self.PATH, {"Authorization": "Bearer nope"}),
            (self.PATH + "?key=" + self.server.gw.ensure_relay_key(), {}),  # relay key is not the profile key
        ):
            with self.subTest(path=path, headers=headers):
                status, _h, raw = self.server.request("GET", path, headers=headers)
                self.assertEqual(status, 401)
                self.assertEqual(json.loads(raw), {"ok": False, "error": "Unauthorized"})

    def _check_download(self, status: int, headers: Message, raw: bytes) -> Dict[str, Any]:
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/x-apple-aspen-config")
        self.assertEqual(headers["Content-Disposition"], 'attachment; filename="FreeVPN-Relay.mobileconfig"')
        self.assertEqual(headers["Cache-Control"], "no-store")
        # install.js loads this in a same-origin iframe; WebKit checks these on
        # the framed response before it can become a profile download.
        self.assertEqual(headers["X-Frame-Options"], "SAMEORIGIN")
        self.assertIn("frame-ancestors 'self'", headers["Content-Security-Policy"])
        self.assertNotIn("'none'", headers["Content-Security-Policy"].split("frame-ancestors", 1)[1].split(";")[0])
        return _relay_payload(raw)

    def test_download_with_profile_key(self):
        # iOS Safari navigates to the link: no Authorization header.
        key = self.server.profile_key()
        payload = self._check_download(*self.server.request("GET", f"{self.PATH}?key={key}"))
        self.assertEqual(
            payload["Relays"][0]["AdditionalHTTPHeaderFields"]["X-FreeVPN-Relay-Key"],
            self.server.gw.ensure_relay_key(),
        )
        self.assertIn("freevpn.labyrinth.buzz", payload["ExcludedDomains"])

    def test_download_with_bearer_but_not_query_token(self):
        self._check_download(*self.server.request("GET", self.PATH, headers=self.bearer()))
        status, _h, _b = self.server.request("GET", f"{self.PATH}?token={TOKEN}")
        self.assertEqual(status, 401)  # the admin token never rides in a URL

    def test_excludes_pwa_hosts(self):
        key = self.server.profile_key()
        # ?origin= is honoured only for hosts the gateway is configured to serve.
        self.server.srv.allowed_hosts.add("phone.example.org")
        payload = self._check_download(
            *self.server.request(
                "GET",
                f"{self.PATH}?key={key}&origin=https%3A%2F%2Fphone.example.org",
                headers={"Host": "gateway.lan:8787"},
            )
        )
        for host in ("phone.example.org", "gateway.lan", "freevpn.labyrinth.buzz", RELAY_HOST, "localhost", "local"):
            self.assertIn(host, payload["ExcludedDomains"])

    def test_bad_host_header_is_refused(self):
        key = self.server.profile_key()
        for host in ("evil.com/x", "evil.example"):
            status, _h, raw = self.server.request("GET", f"{self.PATH}?key={key}", headers={"Host": host})
            self.assertEqual(status, 421, host)
            self.assertIn("FREEVPN_ALLOWED_HOSTS", json.loads(raw)["error"])


class TestMobileconfigRouteDisabled(unittest.TestCase):
    def test_404_when_relay_host_unset(self):
        with tempfile.TemporaryDirectory() as tmp:
            server = _RelayServer(tmp, relay_host="")
            try:
                key = server.profile_key()
                status, _h, raw = server.request("GET", f"/api/relay/apple.mobileconfig?key={key}")
                self.assertEqual(status, 404)
                self.assertFalse(json.loads(raw)["ok"])
                status, _h, raw = server.request(
                    "GET", "/api/relay/config", headers={"Authorization": f"Bearer {TOKEN}"}
                )
                cfg = json.loads(raw)
                self.assertFalse(cfg["enabled"])
                self.assertEqual((cfg["relay_url"], cfg["mobileconfig_url"], cfg["excluded_domains"]), ("", "", []))
            finally:
                server.close()


class TestRelayEventRoute(RelayHttpTestCase):
    server_kwargs = {"enable_phone_auto_connect": True}
    PATH = "/api/relay/event"

    def setUp(self) -> None:
        super().setUp()
        patcher = mock.patch.object(self.server.gw, "connect", return_value={"ok": True})
        self.connect = patcher.start()
        self.addCleanup(patcher.stop)

    def internal(self, **extra: str) -> Dict[str, str]:
        return {"X-FreeVPN-Internal-Key": self.server.relay_notify_key(), **extra}

    def post(self, body: Dict[str, Any], headers: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        status, _h, raw = self.server.request("POST", self.PATH, body=body, headers=headers)
        return status, json.loads(raw)

    def _post_raw(self, raw_body: bytes) -> Tuple[int, Dict[str, Any]]:
        conn = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=10)
        try:
            conn.request("POST", self.PATH, body=raw_body, headers={"Content-Type": "application/json", **self.internal()})
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read())
        finally:
            conn.close()

    def test_non_integer_counters_are_a_400_not_a_dropped_connection(self):
        for body in (b'{"event":"activity","rx":Infinity}', b'{"event":"activity","rx":1e400}',
                     b'{"event":"activity","rx":NaN}', b'{"event":"activity","rx":1e300}',
                     b'{"event":"activity","rx":1.5}', b'{"event":"activity","rx":"12"}'):
            with self.subTest(body=body):
                status, data = self._post_raw(body)
                self.assertEqual(status, 400)
                self.assertFalse(data["ok"])
                self.assertIn("integers", data["error"])
        self.assertEqual(self.server.gw.tunnel_stats()["tunnel_rx_bytes"], 0)
        status, data = self._post_raw(b'{"event":"activity","rx":1e400}')  # the server is still serving
        self.assertEqual(status, 400)
        status, _ = self._post_raw(b'{"event":"activity","rx":99999999999999999999999}')
        self.assertEqual(status, 200)
        self.assertEqual(self.server.gw.tunnel_stats()["tunnel_rx_bytes"], 2**53)

    def test_unexpected_error_is_a_json_500(self):
        err = io.StringIO()
        with mock.patch.object(self.server.gw, "record_relay_event", side_effect=RuntimeError("boom")), \
                contextlib.redirect_stderr(err):
            status, data = self.post({"event": "connect"}, self.internal())
        self.assertEqual((status, data), (500, {"ok": False, "error": "Internal error"}))
        self.assertIn("POST /api/relay/event", err.getvalue())

    def test_connect_event_triggers_auto_connect(self):
        status, data = self.post({"event": "connect"}, self.internal())
        self.assertEqual((status, data), (200, {"ok": True}))
        for thread in (self.server.gw._phone_ac_thread, self.server.gw._async_thread):
            if thread is not None:
                thread.join(5)
        self.connect.assert_called_once()
        self.assertTrue(self.server.gw.tunnel_stats()["tunnel_connected"])

    def test_activity_and_disconnect(self):
        self.post({"event": "connect"}, self.internal())
        self.post({"event": "activity", "rx": 1000, "tx": 2000}, self.internal())
        status, _ = self.post({"event": "disconnect", "rx": 0, "tx": 0}, self.internal())
        self.assertEqual(status, 200)
        stats = self.server.gw.tunnel_stats()
        self.assertEqual((stats["tunnel_rx_bytes"], stats["tunnel_tx_bytes"]), (1000, 2000))
        self.assertEqual(stats["tunnel_active_conns"], 0)

    def test_open_tunnel_count_resyncs_the_gateway(self):
        self.post({"event": "connect", "active": 1}, self.internal())
        self.post({"event": "connect", "active": 2}, self.internal())
        # Both disconnects were lost; the relay resends its count.
        status, data = self.post({"event": "activity", "rx": 0, "tx": 0, "active": 0}, self.internal())
        self.assertEqual((status, data), (200, {"ok": True}))
        self.assertEqual(self.server.gw.tunnel_stats()["tunnel_active_conns"], 0)
        status, data = self.post({"event": "connect", "active": "1"}, self.internal())
        self.assertEqual(status, 400)
        self.assertIn("active", data["error"])

    def test_rejects_without_internal_key(self):
        for headers in (
            {},
            {"X-FreeVPN-Internal-Key": "wrong"},
            {"Authorization": f"Bearer {TOKEN}"},  # the web token is not enough
            {"X-FreeVPN-Internal-Key": self.server.gw.ensure_relay_key()},
            # Once the relay has its own notify key, the phone-facing profile key is not enough either.
            *([{"X-FreeVPN-Internal-Key": self.server.profile_key()}]
              if hasattr(self.server.gw, "verify_relay_notify_key") else []),
        ):
            with self.subTest(headers=headers):
                status, data = self.post({"event": "connect"}, headers)
                self.assertEqual(status, 403)
                self.assertFalse(data["ok"])
        self.assertEqual(self.server.gw.tunnel_stats()["tunnel_total_conns"], 0)

    def test_rejects_proxied_requests(self):
        # cloudflared on loopback adds forwarding headers; never trust those.
        for name in ("X-Forwarded-For", "CF-Connecting-IP", "X-Real-IP", "Forwarded"):
            with self.subTest(header=name):
                status, _ = self.post({"event": "connect"}, self.internal(**{name: "203.0.113.5"}))
                self.assertEqual(status, 403)
        self.assertEqual(self.server.gw.tunnel_stats()["tunnel_total_conns"], 0)

    def test_profile_version_is_forwarded(self):
        status, data = self.post({"event": "connect", "profile_version": 1}, self.internal())
        self.assertEqual((status, data), (200, {"ok": True}))
        self.assertEqual(self.server.gw._relay_last_profile_version, 1)
        self.assertIs(self.server.gw.status()["relay_profile_outdated"], True)
        status, _ = self.post({"event": "connect", "profile_version": 2}, self.internal())
        self.assertEqual(status, 200)
        self.assertIs(self.server.gw.status()["relay_profile_outdated"], False)
        # What freevpn-relay sends for a CONNECT --min-profile-version refused.
        status, _ = self.post({"event": "activity", "rx": 0, "tx": 0, "profile_version": 1}, self.internal())
        self.assertEqual(status, 200)
        self.assertIs(self.server.gw.status()["relay_profile_outdated"], True)

    def test_bad_profile_version_is_400(self):
        for body in (b'{"event":"connect","profile_version":0}', b'{"event":"connect","profile_version":"2"}',
                     b'{"event":"connect","profile_version":2.5}', b'{"event":"connect","profile_version":true}',
                     b'{"event":"connect","profile_version":1e400}'):
            with self.subTest(body=body):
                status, data = self._post_raw(body)
                self.assertEqual(status, 400)
                self.assertIn("profile_version", data["error"])
        self.assertEqual(self.server.gw.tunnel_stats()["tunnel_total_conns"], 0)

    def test_bad_event_is_400(self):
        status, data = self.post({"event": "explode"}, self.internal())
        self.assertEqual(status, 400)
        self.assertFalse(data["ok"])

    def test_non_loopback_client_rejected(self):
        handler = web_app.GatewayRequestHandler.__new__(web_app.GatewayRequestHandler)
        handler.headers = Message()
        for addr, ok in (("127.0.0.1", True), ("::1", True), ("192.168.1.20", False), ("172.17.0.1", False)):
            with self.subTest(addr=addr):
                handler.client_address = (addr, 50000)
                self.assertIs(handler._is_direct_loopback(), ok)


# -- PWA ----------------------------------------------------------------------


class TestRelayUi(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = (WEB_UI / "index.html").read_text(encoding="utf-8")
        cls.js = (WEB_UI / "app.js").read_text(encoding="utf-8")

    def test_settings_deep_links(self):
        # iOS 27 Safari refuses App-prefs: links ("failed to open settings"),
        # so the iPhone steps are plain text. macOS Safari still opens
        # x-apple.systempreferences: links.
        self.assertNotIn("App-prefs:", self.html)
        self.assertIn('id="settingsSteps"', self.html)
        self.assertIn('href="x-apple.systempreferences:com.apple.Profiles-Settings.extension"', self.html)
        self.assertIn("PROFILE_PENDING_MS = 8 * 60 * 1000", self.js)

    def test_gateway_direct_notice_prefers_phone_direct_active(self):
        # tunnel_connected stays true for 120 s after Disconnect closes the
        # relay tunnels; phone_direct_active does not count those.
        self.assertIn("st.phone_direct_active !== undefined", self.js)
        self.assertIn("const gatewayDirect = !running && !busy && phoneDirect;", self.js)
        i18n = (STATIC / "i18n.js").read_text(encoding="utf-8")
        relay = re.search(r'"notice\.gatewayDirectRelay": "([^"]*)"', i18n).group(1)
        app = re.search(r'"notice\.gatewayDirectApp": "([^"]*)"', i18n).group(1)
        for text in (relay, app):
            self.assertNotIn("Unknown server error", text)
            self.assertIn("VPN is off", text)
        self.assertIn("Hiddify", relay)

    def test_relay_guide_is_upfront_about_turning_off(self):
        guide = self.html[self.html.index('id="guideRelay"'):self.html.index("</section>", self.html.index('id="guideRelay"'))]
        self.assertIn('data-i18n="relay.offNote"', guide)
        alt = self.html[self.html.index('id="hiddifyAlt"'):self.html.index("</details>", self.html.index('id="hiddifyAlt"'))]
        self.assertIn('data-i18n="relay.useHiddify"', alt)
        self.assertIn("1-tap off", alt)


class TestInstallPage(unittest.TestCase):
    """/install: the full page that hands the relay profile to iOS/macOS."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.html = (WEB_UI / "install.html").read_text(encoding="utf-8")
        cls.page_js = (STATIC / "install.js").read_text(encoding="utf-8")

    def test_markup_ids_wired(self):
        for elem_id in (
            "installTitle", "installStatus", "installStatusText", "stepOpen", "stepInstall",
            "installExpiry", "installAgainBtn", "installDirectLink", "installManage",
        ):
            with self.subTest(id=elem_id):
                self.assertEqual(self.html.count(f'id="{elem_id}"'), 1)
                self.assertIn(f'"{elem_id}"', self.page_js)
        self.assertIn('id="installBackBtn" href="/setup"', self.html)
        self.assertIn('src="/static/install.js', self.html)

    def test_only_same_origin_profile_paths(self):
        m = re.search(r"const PROFILE_PATH = /(.+)/;", self.page_js)
        self.assertIsNotNone(m)
        pattern = re.compile(m.group(1))
        self.assertTrue(pattern.match("/api/relay/apple.mobileconfig"))
        self.assertTrue(pattern.match("/api/relay/apple.mobileconfig?key=abc_DEF-1&origin=https%3A%2F%2Fx"))
        for bad in (
            "https://evil.example/api/relay/apple.mobileconfig",
            "//evil.example/api/relay/apple.mobileconfig",
            "javascript:alert(1)",
            "/api/relay/apple.mobileconfig?x=1#frag",
            "/api/relay/apple.mobileconfig/../../x",
            "/api/status",
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(pattern.match(bad))

    def test_profile_key_leaves_the_address_bar(self):
        # ?p= carries the long-lived profile key: keep it in sessionStorage
        # and out of Safari history, but still usable for reloads.
        self.assertIn('PROFILE_STORE = "freevpn_relay_profile"', self.page_js)
        self.assertIn("sessionStorage.setItem(PROFILE_STORE, fromUrl)", self.page_js)
        self.assertIn("sessionStorage.getItem(PROFILE_STORE)", self.page_js)
        self.assertIn('history.replaceState(null, "", "/install" + (os ? "?os="', self.page_js)
        self.assertNotIn('params.get("p") ||', self.page_js)

    def test_failed_profile_is_not_reported_as_sent(self):
        js = self.page_js
        body = js[js.index("async function download()"):js.index("function applyPlatform()")]
        check = body.index("await profileAnswers(src)")
        self.assertLess(check, body.index('document.createElement("iframe")'))
        self.assertLess(check, body.index('"install.sent"'))
        self.assertLess(body.index('setStatus("install.failed", "warn")'), body.index('document.createElement("iframe")'))
        self.assertIn("res.status === 200", js)


if __name__ == "__main__":
    unittest.main()
