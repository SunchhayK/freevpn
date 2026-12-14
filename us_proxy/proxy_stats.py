"""In-memory connection counters for the local proxy.

The proxy runs on one asyncio loop, so the counters are plain integers with no
locking.  :meth:`ProxyStats.snapshot` returns a JSON-ready dict that the proxy
serves at ``GET /__us-proxy/stats`` and that ``us-proxy status --json`` embeds.
"""

from __future__ import annotations

import time
from typing import Any, Callable, Dict

__all__ = ["ProxyStats", "MAX_UPSTREAMS"]

# Pool proxies churn, so the per-upstream table is capped; the least used
# entries are dropped first.
MAX_UPSTREAMS = 128


class ProxyStats:
    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self.started_at = clock()
        self.active = 0
        self.total = 0
        self.bytes_up = 0
        self.bytes_down = 0
        self.failovers = 0
        self.errors = 0
        self.auth_failures = 0
        # Destinations refused by the remote-client policy (loopback, LAN,
        # link-local ...) and connections turned away by the caps.
        self.policy_rejections = 0
        self.overloaded = 0
        self.requests: Dict[str, int] = {"http": 0, "connect": 0, "socks": 0, "local": 0}
        self.routes: Dict[str, int] = {"proxy": 0, "direct": 0, "block": 0}
        self.upstreams: Dict[str, Dict[str, Any]] = {}

    # -- connections ------------------------------------------------------

    def connection_opened(self) -> None:
        self.active += 1
        self.total += 1

    def connection_closed(self) -> None:
        self.active = max(0, self.active - 1)

    def request(self, kind: str) -> None:
        self.requests[kind] = self.requests.get(kind, 0) + 1

    def routed(self, action: str) -> None:
        self.routes[action] = self.routes.get(action, 0) + 1

    def add_up(self, count: int) -> None:
        self.bytes_up += int(count)

    def add_down(self, count: int) -> None:
        self.bytes_down += int(count)

    # -- upstreams --------------------------------------------------------

    def _upstream(self, label: str) -> Dict[str, Any]:
        entry = self.upstreams.get(label)
        if entry is None:
            if len(self.upstreams) >= MAX_UPSTREAMS:
                victim = min(
                    self.upstreams,
                    key=lambda name: (
                        self.upstreams[name]["success"] + self.upstreams[name]["failure"],
                        self.upstreams[name]["last_used"] or 0.0,
                    ),
                )
                del self.upstreams[victim]
            entry = {"success": 0, "failure": 0, "last_error": None, "last_used": None}
            self.upstreams[label] = entry
        entry["last_used"] = round(self._clock(), 3)
        return entry

    def upstream_ok(self, label: str) -> None:
        self._upstream(label)["success"] += 1

    def upstream_failed(self, label: str, error: str = "") -> None:
        entry = self._upstream(label)
        entry["failure"] += 1
        if error:
            entry["last_error"] = error[:200]

    # -- output -----------------------------------------------------------

    def snapshot(self) -> Dict[str, Any]:
        now = self._clock()
        return {
            "started_at": round(self.started_at, 3),
            "uptime": round(max(0.0, now - self.started_at), 3),
            "connections": {"active": self.active, "total": self.total},
            "bytes": {"up": self.bytes_up, "down": self.bytes_down},
            "requests": dict(self.requests),
            "routes": dict(self.routes),
            "failovers": self.failovers,
            "errors": self.errors,
            "auth_failures": self.auth_failures,
            "policy_rejections": self.policy_rejections,
            "overloaded": self.overloaded,
            "upstreams": {name: dict(entry) for name, entry in self.upstreams.items()},
        }
