"""VPNGate CSV source ordering."""

from __future__ import annotations

import os
import unittest
from unittest import mock

from us_proxy import vpngate


class TestCsvUrls(unittest.TestCase):
    MIRRORS = [
        "https://raw.githubusercontent.com/AbolDev/vpngate-mirror/main/vpngate.csv",
        "https://raw.githubusercontent.com/hadi3146/vpngate-mirrors/main/servers.csv",
        "https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html",
    ]

    def test_default_order_is_https_primary_then_github_mirrors(self):
        with mock.patch.dict(
            os.environ, {vpngate.ENV_CSV_URLS: "", vpngate.ENV_ALLOW_HTTP: ""}
        ):
            urls = vpngate.csv_urls()
        self.assertEqual(urls, [vpngate.VPNGATE_CSV_URL, *self.MIRRORS])
        self.assertTrue(vpngate.VPNGATE_CSV_URL.startswith("https://"))
        self.assertEqual(vpngate.VPNGATE_CSV_HTTPS_URL, vpngate.VPNGATE_CSV_URL)
        self.assertTrue(all(url.startswith("https://") for url in urls))
        self.assertNotIn(vpngate.VPNGATE_CSV_HTTP_URL, urls)

    def test_plain_http_copy_is_last_and_opt_in(self):
        with mock.patch.dict(
            os.environ, {vpngate.ENV_CSV_URLS: "", vpngate.ENV_ALLOW_HTTP: "1"}
        ):
            urls = vpngate.csv_urls()
        self.assertEqual(urls[-1], vpngate.VPNGATE_CSV_HTTP_URL)
        self.assertEqual(urls[:-1], [vpngate.VPNGATE_CSV_URL, *self.MIRRORS])
        for value in ("0", "no", "false", ""):
            with mock.patch.dict(
                os.environ, {vpngate.ENV_CSV_URLS: "", vpngate.ENV_ALLOW_HTTP: value}
            ):
                self.assertNotIn(vpngate.VPNGATE_CSV_HTTP_URL, vpngate.csv_urls(), value)

    def test_env_urls_first_and_duplicates_dropped(self):
        extra = "https://example.test/vpngate.csv, " + self.MIRRORS[1]
        with mock.patch.dict(
            os.environ, {vpngate.ENV_CSV_URLS: extra, vpngate.ENV_ALLOW_HTTP: ""}
        ):
            urls = vpngate.csv_urls()
        self.assertEqual(urls[:2], ["https://example.test/vpngate.csv", self.MIRRORS[1]])
        self.assertEqual(len(urls), len(set(urls)))
        self.assertEqual(len(urls), 5)

    def test_provider_tries_mirrors_when_primary_fails(self):
        import tempfile

        from us_proxy import vpn_providers

        header = "*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n"
        calls = []

        def fetcher(url, timeout):
            calls.append(url)
            if url == self.MIRRORS[0]:
                return header + "*\n"
            raise vpn_providers.VpnProviderError(f"down: {url}")

        with mock.patch.dict(
            os.environ, {vpngate.ENV_CSV_URLS: "", vpngate.ENV_ALLOW_HTTP: ""}
        ), tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.VpnGateProvider(cache_dir=tmp, fetcher=fetcher)
            self.assertEqual(prov.fetch_servers(), [])
        self.assertEqual(calls[:2], [vpngate.VPNGATE_CSV_URL, self.MIRRORS[0]])
        self.assertNotIn(vpngate.VPNGATE_CSV_HTTP_URL, calls)


if __name__ == "__main__":
    unittest.main()
