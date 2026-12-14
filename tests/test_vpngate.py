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

    def test_default_order_includes_github_mirrors_after_vpngate(self):
        with mock.patch.dict(os.environ, {vpngate.ENV_CSV_URLS: ""}):
            urls = vpngate.csv_urls()
        self.assertEqual(
            urls,
            [vpngate.VPNGATE_CSV_URL, vpngate.VPNGATE_CSV_HTTPS_URL, *self.MIRRORS],
        )

    def test_env_urls_first_and_duplicates_dropped(self):
        extra = "https://example.test/vpngate.csv, " + self.MIRRORS[1]
        with mock.patch.dict(os.environ, {vpngate.ENV_CSV_URLS: extra}):
            urls = vpngate.csv_urls()
        self.assertEqual(urls[:2], ["https://example.test/vpngate.csv", self.MIRRORS[1]])
        self.assertEqual(len(urls), len(set(urls)))
        self.assertEqual(len(urls), 6)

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

        with mock.patch.dict(os.environ, {vpngate.ENV_CSV_URLS: ""}), tempfile.TemporaryDirectory() as tmp:
            prov = vpn_providers.VpnGateProvider(cache_dir=tmp, fetcher=fetcher)
            self.assertEqual(prov.fetch_servers(), [])
        self.assertEqual(calls[:3], [vpngate.VPNGATE_CSV_URL, vpngate.VPNGATE_CSV_HTTPS_URL, self.MIRRORS[0]])


if __name__ == "__main__":
    unittest.main()
