"""Offline tests for the VPNGate mirror-pool fallback fetch."""

from __future__ import annotations

import json
import threading
import unittest

from us_proxy import vpngate


def _pool(count: int) -> str:
    return json.dumps(
        {
            "servers": [
                {
                    "hostname": f"sg-{i}",
                    "ip": f"10.0.0.{i}",
                    "country_code": "SG",
                    "score": 100 - i,
                    "present_in_latest_source": True,
                    "config": {"path": f"pool/configs/{i}.json"},
                }
                for i in range(count)
            ]
        }
    )


class MirrorPoolParallelTests(unittest.TestCase):
    def test_config_documents_are_fetched_concurrently_in_rank_order(self) -> None:
        # Four config fetches must be in flight together to pass the barrier.
        barrier = threading.Barrier(4, timeout=5)

        def fetcher(url: str, timeout: float) -> str:
            if url == vpngate.VPNGATE_MIRROR_POOL_URL:
                return _pool(4)
            barrier.wait()
            if url.endswith("/2.json"):
                raise OSError("one config is gone")
            return json.dumps({"openvpn_config_base64": "Q0xJRU5U"})

        servers = vpngate.fetch_mirror_pool_servers("SG", fetcher=fetcher, limit=8)
        self.assertEqual([s.hostname for s in servers], ["sg-0", "sg-1", "sg-3"])

    def test_limit_bounds_the_number_of_config_fetches(self) -> None:
        calls = []
        lock = threading.Lock()

        def fetcher(url: str, timeout: float) -> str:
            with lock:
                calls.append(url)
            if url == vpngate.VPNGATE_MIRROR_POOL_URL:
                return _pool(12)
            return json.dumps({"openvpn_config_base64": "Q0xJRU5U"})

        servers = vpngate.fetch_mirror_pool_servers("SG", fetcher=fetcher, limit=3)
        self.assertEqual([s.hostname for s in servers], ["sg-0", "sg-1", "sg-2"])
        self.assertEqual(len(calls), 4)


if __name__ == "__main__":
    unittest.main()
