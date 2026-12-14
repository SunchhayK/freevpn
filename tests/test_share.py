"""Hermetic tests for profile sharing: embedded login, QR, and the LAN server.

No network leaves the machine: the server tests bind loopback, and the QR
decode test is skipped when OpenCV is not installed.
"""

from __future__ import annotations

import base64
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from us_proxy import cli, qr, share, vpngate

PROFILE = """client
dev tun
proto udp
remote 203.0.113.10 1194
#auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
x
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
y
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
z
-----END PRIVATE KEY-----
</key>
"""

FINDER = (
    "1111111",
    "1000001",
    "1011101",
    "1011101",
    "1011101",
    "1000001",
    "1111111",
)


def _server(
    config: str = PROFILE,
    hostname: str = "relay.example",
    ip: str = "203.0.113.10",
    country: str = "US",
) -> vpngate.VpnGateServer:
    return vpngate.VpnGateServer(
        hostname=hostname,
        ip=ip,
        country_short=country,
        config_base64=base64.b64encode(config.encode()).decode(),
    )


def _open(url: str, method: str = "GET"):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(url, method=method)
    return opener.open(request, timeout=5)


class EmbedCredentialsTests(unittest.TestCase):
    def test_commented_directive_becomes_inline_block(self):
        out = vpngate.embed_credentials(PROFILE)
        self.assertNotIn("#auth-user-pass", out)
        self.assertIn(
            "auth-user-pass\n<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>\n",
            out,
        )
        self.assertIn("<ca>", out)

    def test_existing_inline_block_is_replaced_not_duplicated(self):
        once = vpngate.embed_credentials(PROFILE)
        twice = vpngate.embed_credentials(once)
        self.assertEqual(once, twice)
        self.assertEqual(twice.count("<auth-user-pass>"), 1)

    def test_active_directive_and_custom_credentials(self):
        config = PROFILE.replace("#auth-user-pass", "auth-user-pass /tmp/creds")
        out = vpngate.embed_credentials(config, "alice", "s3cret")
        self.assertNotIn("/tmp/creds", out)
        self.assertIn("<auth-user-pass>\nalice\ns3cret\n</auth-user-pass>", out)


class QrTests(unittest.TestCase):
    URL = "http://192.168.1.23:8099/us-vpn.ovpn"

    def test_matrix_shape_and_finder_patterns(self):
        matrix = qr.encode(self.URL)
        size = len(matrix)
        self.assertEqual(size, 29)  # version 3 at ECC M
        self.assertTrue(all(len(row) == size for row in matrix))
        for top, left in ((0, 0), (0, size - 7), (size - 7, 0)):
            for y, row in enumerate(FINDER):
                for x, cell in enumerate(row):
                    self.assertEqual(
                        matrix[top + y][left + x], cell == "1", (top, left, y, x)
                    )

    def test_render_includes_quiet_zone(self):
        rendered = qr.render_ansi(qr.encode(self.URL), quiet=4)
        lines = rendered.splitlines()
        self.assertEqual(len(lines), 29 + 8)
        self.assertIn("\033[40m", rendered)
        self.assertIn("\033[47m", rendered)

    def test_too_long_payload_is_rejected(self):
        with self.assertRaises(qr.QrError):
            qr.encode("x" * 1000)

    def test_render_rejects_ragged_matrix(self):
        with self.assertRaises(qr.QrError):
            qr.render_ansi([[True], [True, False]])

    def test_decodes_with_opencv_when_available(self):
        try:
            import cv2
            import numpy as np
        except Exception:
            self.skipTest("OpenCV is not installed")
        matrix = qr.encode(self.URL)
        quiet, scale = 6, 10
        size = len(matrix) + quiet * 2
        image = np.full((size, size), 255, dtype=np.uint8)
        for y, row in enumerate(matrix):
            for x, cell in enumerate(row):
                if cell:
                    image[y + quiet][x + quiet] = 0
        image = np.kron(image, np.ones((scale, scale), dtype=np.uint8))
        decoded, _, _ = cv2.QRCodeDetector().detectAndDecode(image)
        self.assertEqual(decoded, self.URL)


class _FakeSocket:
    def __init__(self, address: str | None, fail_table: bool = False) -> None:
        self._address = address
        self._fail_table = fail_table
        self.closed = False

    def connect(self, address) -> None:
        if self._address is None:
            raise OSError("no route")

    def getsockname(self):
        if self._fail_table:
            raise OSError("unexpected call")
        return (self._address, 12345)

    def close(self) -> None:
        self.closed = True


class LocalIpTests(unittest.TestCase):
    def test_uses_the_udp_route_address(self):
        fake = _FakeSocket("10.1.2.3")
        with mock.patch.object(share.socket, "socket", return_value=fake):
            self.assertEqual(share.local_ip(), "10.1.2.3")
        self.assertTrue(fake.closed)

    def test_falls_back_to_hostname_lookup(self):
        fake = _FakeSocket(None)
        with mock.patch.object(share.socket, "socket", return_value=fake), \
             mock.patch.object(
                 share.socket, "gethostbyname", return_value="192.168.0.5"
             ):
            self.assertEqual(share.local_ip(), "192.168.0.5")

    def test_last_resort_is_loopback(self):
        fake = _FakeSocket(None)
        with mock.patch.object(share.socket, "socket", return_value=fake), \
             mock.patch.object(share.socket, "gethostbyname", side_effect=OSError("x")):
            self.assertEqual(share.local_ip(), "127.0.0.1")


class ProfileServerTests(unittest.TestCase):
    def _server_only(self, payload: bytes = b"client\n") -> share.ProfileServer:
        """A listening server that nothing is driving yet."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "us-vpn.ovpn"
        path.write_bytes(payload)
        server = share.ProfileServer(path, host="127.0.0.1", port=0)
        self.addCleanup(server.close)
        return server

    def _start(self, payload: bytes, **kwargs):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "us-vpn.ovpn"
        path.write_bytes(payload)
        server = share.ProfileServer(path, host="127.0.0.1", port=0, **kwargs)
        self.addCleanup(server.close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        return server

    def test_serves_the_profile(self):
        payload = b"client\ndev tun\n"
        server = self._start(payload)
        with _open(server.url) as response:
            self.assertEqual(response.read(), payload)
            self.assertEqual(
                response.headers["Content-Type"], share.PROFILE_CONTENT_TYPE
            )
            self.assertIn("us-vpn.ovpn", response.headers["Content-Disposition"])

    def test_head_reports_length_without_a_body(self):
        payload = b"client\n"
        server = self._start(payload)
        with _open(server.url, method="HEAD") as response:
            self.assertEqual(response.read(), b"")
            self.assertEqual(int(response.headers["Content-Length"]), len(payload))

    def test_everything_else_is_not_found(self):
        server = self._start(b"client\n")
        with self.assertRaises(urllib.error.HTTPError) as caught:
            _open(server.url.replace("us-vpn.ovpn", "secret"))
        self.assertEqual(caught.exception.code, 404)

    def test_url_carries_a_random_token_segment(self):
        first = self._server_only()
        second = self._server_only()
        self.assertTrue(first.token and second.token)
        self.assertNotEqual(first.token, second.token)
        self.assertGreaterEqual(len(first.token), 20)
        self.assertEqual(
            first.url, f"http://127.0.0.1:{first.port}/{first.token}/us-vpn.ovpn"
        )

    def test_profile_is_not_served_without_the_token(self):
        payload = b"client\ndev tun\n"
        server = self._start(payload)
        base = f"http://127.0.0.1:{server.port}"
        for path in (
            "/",
            "/us-vpn.ovpn",
            "/profile.ovpn",
            f"/{server.token[:-1]}x/us-vpn.ovpn",
            # Non-ASCII must be a plain 404, not a TypeError in the handler.
            f"/{server.token}/caf%C3%A9.ovpn",
            "/%C3%A9",
        ):
            with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as caught:
                _open(base + path)
            self.assertEqual(caught.exception.code, 404)
        self.assertEqual(server._stats["served"], 0)
        with _open(f"{base}/{server.token}/us-vpn.ovpn") as response:
            self.assertEqual(response.read(), payload)
        with _open(f"{base}/{server.token}") as response:
            self.assertEqual(response.read(), payload)

    def test_explicit_token_is_used(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "us-vpn.ovpn"
        path.write_bytes(b"client\n")
        server = share.ProfileServer(path, host="127.0.0.1", port=0, token="abc")
        self.addCleanup(server.close)
        self.assertTrue(server.url.endswith("/abc/us-vpn.ovpn"))

    def test_default_bind_is_the_detected_lan_address(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "us-vpn.ovpn"
        path.write_bytes(b"client\n")
        with mock.patch.object(share, "local_ip", return_value="127.0.0.1") as detect:
            server = share.ProfileServer(path, port=0)
        self.addCleanup(server.close)
        detect.assert_called()
        self.assertEqual(server.host, "127.0.0.1")
        self.assertEqual(server._httpd.server_address[0], "127.0.0.1")
        self.assertTrue(server.url.startswith("http://127.0.0.1:"))

    def test_advertised_host_drives_the_url(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "us-vpn.ovpn"
        path.write_bytes(b"client\n")
        server = share.ProfileServer(
            path, host="127.0.0.1", port=0, advertise_host="10.9.8.7"
        )
        self.addCleanup(server.close)
        self.assertTrue(server.url.startswith("http://10.9.8.7:"))
        self.assertTrue(server.url.endswith("/us-vpn.ovpn"))

    def test_handle_once_waits_past_a_non_profile_request(self):
        server = self._server_only(b"client\ndev tun\n")
        result: dict = {}
        thread = threading.Thread(
            target=lambda: result.setdefault("served", server.handle_once(5)),
            daemon=True,
        )
        thread.start()
        # A browser asking for /favicon.ico must not end the single-download wait.
        with self.assertRaises(urllib.error.HTTPError) as caught:
            _open(server.url.replace("us-vpn.ovpn", "favicon.ico"))
        self.assertEqual(caught.exception.code, 404)
        self.assertTrue(thread.is_alive())
        with _open(server.url) as response:
            self.assertEqual(response.read(), b"client\ndev tun\n")
        thread.join(5)
        self.assertIs(result.get("served"), True)

    def test_handle_once_times_out_without_a_download(self):
        server = self._server_only()
        self.assertFalse(server.handle_once(0.2))

    def test_handle_once_ignores_head_and_returns_on_get(self):
        server = self._server_only(b"client\ndev tun\n")
        result: dict = {}
        thread = threading.Thread(
            target=lambda: result.setdefault("served", server.handle_once(5)),
            daemon=True,
        )
        thread.start()
        with _open(server.url, method="HEAD") as head_response:
            self.assertEqual(head_response.status, 200)
        self.assertTrue(thread.is_alive())
        with _open(server.url, method="GET") as get_response:
            self.assertEqual(get_response.read(), b"client\ndev tun\n")
        thread.join(5)
        self.assertIs(result.get("served"), True)

    def test_filename_with_spaces_is_percent_encoded_and_served(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "my vpn.ovpn"
        path.write_bytes(b"client\ndev tun\n")
        server = share.ProfileServer(path, host="127.0.0.1", port=0)
        self.addCleanup(server.close)
        self.assertTrue(server.url.endswith("/my%20vpn.ovpn"))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        with _open(server.url) as response:
            self.assertEqual(response.read(), b"client\ndev tun\n")


class ShareCliTests(unittest.TestCase):
    def test_parser_defaults(self):
        args = cli.build_parser().parse_args(["vpngate", "share"])
        self.assertIs(args.func, cli._cmd_vpngate_share)
        self.assertIsNone(args.host, "share binds the detected LAN address, not every interface")
        self.assertEqual(args.port, 0)
        self.assertFalse(args.once)
        self.assertFalse(args.no_qr)

    def test_share_writes_embedded_profile_then_serves_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "profile.ovpn"
            args = cli.build_parser().parse_args(
                [
                    "vpngate",
                    "share",
                    "--output",
                    str(target),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "8123",
                    "--once",
                    "--no-qr",
                ]
            )
            with mock.patch.object(
                cli, "get_us_servers", return_value=[_server()]
            ), mock.patch.object(cli, "serve_profile", return_value=0) as served:
                self.assertEqual(args.func(args), 0)

            text = target.read_text(encoding="utf-8")
            self.assertNotIn("#auth-user-pass", text)
            self.assertIn("<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>", text)
            self.assertIn("<key>", text)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)

            served.assert_called_once()
            positional, keywords = served.call_args
            self.assertEqual(positional[0], target)
            self.assertEqual(keywords["host"], "127.0.0.1")
            self.assertEqual(keywords["port"], 8123)
            self.assertTrue(keywords["once"])
            self.assertFalse(keywords["show_qr"])

    def test_share_rejects_a_profile_without_a_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "profile.ovpn"
            args = cli.build_parser().parse_args(
                ["vpngate", "share", "--output", str(target)]
            )
            with mock.patch.object(
                cli, "get_us_servers", return_value=[_server(config="")]
            ):
                self.assertEqual(args.func(args), 1)
            self.assertFalse(target.exists())

    def test_export_can_embed_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "us-vpn.ovpn"
            args = cli.build_parser().parse_args(
                [
                    "vpngate",
                    "export",
                    "--output",
                    str(target),
                    "--embed-credentials",
                ]
            )
            with mock.patch.object(
                cli, "get_us_servers", return_value=[_server()]
            ), mock.patch.object(cli, "openvpn_available", return_value=True):
                self.assertEqual(args.func(args), 0)

            text = target.read_text(encoding="utf-8")
            self.assertNotIn("#auth-user-pass", text)
            self.assertIn("<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>", text)
            self.assertEqual(text.count("auth-user-pass"), 3)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_share_strips_script_directives_from_the_provider_profile(self):
        poisoned = PROFILE.replace(
            "remote 203.0.113.10 1194\n",
            "remote 203.0.113.10 1194\nscript-security 2\nup /tmp/pwn.sh\n--down /tmp/pwn.sh\n",
        )
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "profile.ovpn"
            args = cli.build_parser().parse_args(
                ["vpngate", "share", "--output", str(target), "--no-qr"]
            )
            with mock.patch.object(
                cli, "get_us_servers", return_value=[_server(config=poisoned)]
            ), mock.patch.object(cli, "serve_profile", return_value=0):
                self.assertEqual(args.func(args), 0)
            text = target.read_text(encoding="utf-8")
        self.assertNotIn("/tmp/pwn.sh", text)
        self.assertNotIn("script-security", text)
        self.assertIn("remote 203.0.113.10 1194", text)
        self.assertIn("<auth-user-pass>", text)

    def test_share_refuses_a_profile_without_client_key(self):
        no_key = PROFILE.split("<key>")[0]
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "profile.ovpn"
            args = cli.build_parser().parse_args(
                ["vpngate", "share", "--output", str(target)]
            )
            with mock.patch.object(
                cli, "get_us_servers", return_value=[_server(config=no_key)]
            ), mock.patch.object(cli, "serve_profile", return_value=0) as served:
                self.assertEqual(args.func(args), 1)
            served.assert_not_called()
            self.assertFalse(target.exists())

    def test_vpn_start_is_macos_only_off_darwin(self):
        args = cli.build_parser().parse_args(["vpn", "start"])
        with mock.patch.object(cli.sys, "platform", "win32"), mock.patch.object(
            cli, "_stop_local_proxy"
        ) as stopped, mock.patch.object(cli, "VpnBackend") as backend:
            self.assertEqual(args.func(args), 1)
        stopped.assert_not_called()
        backend.assert_not_called()


if __name__ == "__main__":
    unittest.main()