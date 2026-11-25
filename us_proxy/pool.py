"""Free US HTTP proxy scraping and asynchronous health checking.

Public proxy lists are volatile: each source is fetched independently so one
dead endpoint cannot take the pool down, results are deduplicated by
``(ip, port)`` and then validated over an HTTP ``CONNECT`` probe with a short
timeout.  Only proxies that answered in time are kept.
"""

from __future__ import annotations

import asyncio
import functools
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from . import geo

__all__ = [
    "PROXYSCRAPE_US_URL",
    "MONOSANS_JSON_URL",
    "GEONODE_US_URL",
    "PROBE_TARGET",
    "Proxy",
    "ProxyPool",
    "parse_proxy_line",
    "parse_proxy_lines",
    "proxyscrape_url",
    "geonode_url",
    "fetch_proxyscrape",
    "fetch_monosans",
    "fetch_geonode",
    "dedupe",
    "check_proxy",
]

PROXYSCRAPE_TEMPLATE = (
    "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http"
    "&timeout=5000&country={country}&ssl=all&anonymity=all"
)
MONOSANS_JSON_URL = (
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json"
)
GEONODE_TEMPLATE = (
    "https://proxylist.geonode.com/api/proxy-list"
    "?country={country}&limit=50&page=1&sort_by=lastChecked&sort_type=desc"
)
PROBE_TARGET = ("example.com", 443)
USER_AGENT = "us-proxy/1.0 (proxy pool)"


def proxyscrape_url(country: str = "US") -> str:
    """proxyscrape.com API URL filtered to ``country`` (code resolved first)."""
    return PROXYSCRAPE_TEMPLATE.format(country=geo.normalize_country(country))


def geonode_url(country: str = "US") -> str:
    """GeoNode API URL filtered to ``country`` (code resolved first)."""
    return GEONODE_TEMPLATE.format(country=geo.normalize_country(country))


PROXYSCRAPE_US_URL = proxyscrape_url("US")
GEONODE_US_URL = geonode_url("US")

Fetcher = Callable[[str, float], str]


@dataclass
class Proxy:
    host: str
    port: int
    source: str = ""
    latency: Optional[float] = None
    failures: int = 0

    @property
    def key(self) -> Tuple[str, int]:
        return (self.host, self.port)

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "source": self.source,
            "latency": self.latency,
            "failures": self.failures,
        }

    def __str__(self) -> str:
        return self.address


# ---------------------------------------------------------------------------
# scraping
# ---------------------------------------------------------------------------


def _fetch_text(url: str, timeout: float, fetcher: Optional[Fetcher] = None) -> str:
    if fetcher is not None:
        return fetcher(url, timeout)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise RuntimeError(f"{url} unavailable: {exc}") from exc


def parse_proxy_line(line: str, source: str = "") -> Optional[Proxy]:
    """Parse ``host:port`` (optionally ``scheme://host:port``)."""
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.rstrip("/")
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    host, separator, port_text = text.rpartition(":")
    if not separator or not host:
        return None
    try:
        port = int(port_text)
    except ValueError:
        return None
    if not 1 <= port <= 65535:
        return None
    return Proxy(host=host.strip("[]"), port=port, source=source)


def parse_proxy_lines(text: str, source: str = "") -> List[Proxy]:
    proxies: List[Proxy] = []
    for line in text.splitlines():
        proxy = parse_proxy_line(line, source=source)
        if proxy is not None:
            proxies.append(proxy)
    return proxies


def fetch_proxyscrape(
    timeout: float = 10.0, fetcher: Optional[Fetcher] = None, country: str = "US"
) -> List[Proxy]:
    return parse_proxy_lines(
        _fetch_text(proxyscrape_url(country), timeout, fetcher), source="proxyscrape"
    )


def _monosans_country_code(item: Dict[str, Any]) -> str:
    geolocation = item.get("geolocation")
    if not isinstance(geolocation, dict):
        return ""
    country = geolocation.get("country")
    if not isinstance(country, dict):
        return ""
    iso_code = country.get("iso_code")
    return iso_code.upper() if isinstance(iso_code, str) else ""


def fetch_monosans(
    timeout: float = 10.0, fetcher: Optional[Fetcher] = None, country: str = "US"
) -> List[Proxy]:
    payload = _fetch_text(MONOSANS_JSON_URL, timeout, fetcher)
    try:
        data = json.loads(payload)
    except ValueError as exc:
        raise RuntimeError("monosans returned invalid payload") from exc
    if not isinstance(data, list):
        raise RuntimeError("monosans returned invalid payload")
    wanted = geo.normalize_country(country)
    proxies: List[Proxy] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        protocol = item.get("protocol")
        if not isinstance(protocol, str) or protocol.lower() != "http":
            continue
        if _monosans_country_code(item) != wanted:
            continue
        host = item.get("host")
        if not isinstance(host, str) or not host.strip():
            continue
        try:
            port = int(item.get("port"))
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue
        proxies.append(Proxy(host=host.strip().strip("[]"), port=port, source="monosans"))
    return proxies


def fetch_geonode(
    timeout: float = 10.0, fetcher: Optional[Fetcher] = None, country: str = "US"
) -> List[Proxy]:
    payload = _fetch_text(geonode_url(country), timeout, fetcher)
    try:
        data = json.loads(payload)
    except ValueError as exc:
        raise RuntimeError(f"GeoNode returned invalid JSON: {exc}") from exc
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise RuntimeError("GeoNode returned an unexpected payload")
    proxies: List[Proxy] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        proxy = parse_proxy_line(
            f"{row.get('ip', '')}:{row.get('port', '')}", source="geonode"
        )
        if proxy is not None:
            proxies.append(proxy)
    return proxies


def dedupe(proxies: Iterable[Proxy]) -> List[Proxy]:
    seen: Dict[Tuple[str, int], Proxy] = {}
    for proxy in proxies:
        if proxy.key not in seen:
            seen[proxy.key] = proxy
    return list(seen.values())


# ---------------------------------------------------------------------------
# health checking
# ---------------------------------------------------------------------------


async def check_proxy(
    proxy: Proxy,
    timeout: float = 2.5,
    target: Tuple[str, int] = PROBE_TARGET,
) -> bool:
    """TCP connect + HTTP ``CONNECT`` probe; records latency on success."""
    started = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy.host, proxy.port), timeout
        )
    except (OSError, asyncio.TimeoutError):
        return False
    try:
        host, port = target
        request = (
            f"CONNECT {host}:{port} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Proxy-Connection: close\r\n\r\n"
        )
        writer.write(request.encode("latin-1"))
        await asyncio.wait_for(writer.drain(), timeout)
        status_line = await asyncio.wait_for(reader.readline(), timeout)
        if not status_line.startswith(b"HTTP/"):
            return False
        parts = status_line.split()
        if len(parts) < 2 or parts[1] != b"200":
            return False
        proxy.latency = round(time.monotonic() - started, 3)
        return True
    except (OSError, asyncio.TimeoutError):
        return False
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, asyncio.TimeoutError):
            pass


def _proxy_key(proxy: Proxy | str | Tuple[str, int]) -> Optional[Tuple[str, int]]:
    if isinstance(proxy, Proxy):
        return proxy.key
    if isinstance(proxy, str):
        parsed = parse_proxy_line(proxy)
        return parsed.key if parsed else None
    if isinstance(proxy, tuple) and len(proxy) == 2:
        try:
            return (str(proxy[0]), int(proxy[1]))
        except (TypeError, ValueError):
            return None
    return None


# ---------------------------------------------------------------------------
# pool
# ---------------------------------------------------------------------------


class ProxyPool:
    """Holds validated US proxies and refreshes them from the public lists."""

    def __init__(
        self,
        max_proxies: int = 30,
        max_candidates: int = 120,
        fetch_timeout: float = 10.0,
        check_timeout: float = 2.5,
        concurrency: int = 60,
        sources: Optional[Sequence[Callable[..., List[Proxy]]]] = None,
        fetcher: Optional[Fetcher] = None,
        min_refresh_interval: float = 30.0,
        max_failures: int = 3,
        country: str = "US",
        verify_country: Optional[bool] = None,
    ) -> None:
        self.max_proxies = max(1, int(max_proxies))
        self.max_candidates = max(1, int(max_candidates))
        self.fetch_timeout = fetch_timeout
        self.check_timeout = check_timeout
        self.concurrency = max(1, int(concurrency))
        self.min_refresh_interval = min_refresh_interval
        self.max_failures = max(1, int(max_failures))
        self.country = geo.normalize_country(country)
        self._custom_sources = sources is not None
        # Public lists are labelled by country but occasionally mislabel an IP.
        # Non-US pools fetched from the default sources therefore re-check the
        # egress country before keeping a candidate.  Explicit ``sources`` /
        # ``fetcher`` callers keep full control (and stay offline in tests).
        self.verify_country = (
            bool(verify_country)
            if verify_country is not None
            else (self.country != "US" and not self._custom_sources and fetcher is None)
        )
        # A sweep that finds nothing is retried sooner than ``min_refresh_interval``
        # but not on every request, so a burst of failures cannot stampede the
        # public lists.
        self._cooldown_after_empty: float = 5.0
        if sources is not None:
            self._sources = tuple(sources)
        elif self.country == "US":
            self._sources = (fetch_proxyscrape, fetch_monosans, fetch_geonode)
        else:
            # ``refresh`` calls each source as ``source(timeout, fetcher)``; bind
            # the country so the two-positional-argument call shape is kept.
            self._sources = tuple(
                functools.partial(fn, country=self.country)
                for fn in (fetch_proxyscrape, fetch_monosans, fetch_geonode)
            )
        self._fetcher = fetcher
        self._proxies: List[Proxy] = []
        self._dead: set[Tuple[str, int]] = set()
        self._index = 0
        self._last_attempt: float = 0.0
        self._last_refresh: float = 0.0
        self._lock = asyncio.Lock()
        self._ensure_lock = asyncio.Lock()
        self.last_errors: List[str] = []

    # -- inspection -------------------------------------------------------

    def size(self) -> int:
        return len(self._live())

    def list_proxies(self) -> List[Proxy]:
        return list(self._live())

    def get_proxy(self) -> Optional[Proxy]:
        """Return the next live proxy in round-robin order."""
        live = self._live()
        if not live:
            return None
        proxy = live[self._index % len(live)]
        self._index = (self._index + 1) % len(live)
        return proxy

    def candidates(self, limit: int = 5) -> List[Proxy]:
        """Return up to ``limit`` live proxies for upstream failover."""
        return self._live()[: max(0, limit)]

    def mark_failed(self, proxy: Proxy | str | Tuple[str, int]) -> None:
        """Record one failure, evicting only after ``max_failures``."""
        key = _proxy_key(proxy)
        if key is None:
            return
        candidate = next(
            (live for live in self._proxies if live.key == key), None
        )
        if candidate is None:
            # Stale report (the proxy already left the pool): nothing to do.
            return
        candidate.failures += 1
        if candidate.failures < self.max_failures:
            return
        self._dead.add(key)
        self._proxies = [live for live in self._proxies if live.key != key]

    def _live(self) -> List[Proxy]:
        live = [proxy for proxy in self._proxies if proxy.key not in self._dead]
        live.sort(
            key=lambda proxy: (
                proxy.failures,
                proxy.latency if proxy.latency is not None else 99.0,
            )
        )
        return live

    # -- refresh ----------------------------------------------------------

    async def refresh(
        self, max_proxies: Optional[int] = None, max_candidates: Optional[int] = None
    ) -> int:
        """Scrape every source, validate, and replace the pool contents."""
        async with self._lock:
            limit = max_proxies or self.max_proxies
            candidate_limit = max_candidates or self.max_candidates
            self._last_attempt = time.monotonic()

            fetches = [
                asyncio.to_thread(source, self.fetch_timeout, self._fetcher)
                for source in self._sources
            ]
            results = await asyncio.gather(*fetches, return_exceptions=True)

            collected: List[Proxy] = []
            errors: List[str] = []
            for source, result in zip(self._sources, results):
                name = getattr(source, "__name__", str(source))
                if isinstance(result, BaseException):
                    errors.append(f"{name}: {result}")
                else:
                    collected.extend(result)
            self.last_errors = errors

            candidates = dedupe(collected)[:candidate_limit]
            self._dead.clear()
            semaphore = asyncio.Semaphore(self.concurrency)
            checked = await asyncio.gather(
                *(self._check(proxy, semaphore) for proxy in candidates)
            )
            alive = [proxy for proxy in checked if proxy is not None]
            alive.sort(
                key=lambda proxy: (
                    proxy.latency if proxy.latency is not None else 99.0, proxy.failures
                )
            )
            self._proxies = alive[:limit]
            self._index = 0
            self._last_refresh = time.monotonic()
            return len(self._proxies)

    async def _check(
        self, proxy: Proxy, semaphore: asyncio.Semaphore
    ) -> Optional[Proxy]:
        async with semaphore:
            try:
                ok = await check_proxy(proxy, timeout=self.check_timeout)
            except Exception:  # a broken proxy must not abort the whole sweep
                return None
            if not ok:
                return None
            if self.verify_country:
                try:
                    info = await asyncio.to_thread(
                        geo.get_geo,
                        None,
                        f"http://{proxy.address}",
                        self.check_timeout,
                        False,
                    )
                except Exception:  # an unverifiable proxy is treated as mismatched
                    return None
                if not info.is_country(self.country):
                    return None
            return proxy

    async def ensure_ready(self, min_size: int = 1) -> int:
        """Refresh lazily, at most once per ``min_refresh_interval`` seconds.

        An empty pool is refreshed sooner than the normal interval so a burst
        of upstream failures can recover quickly, but no faster than
        ``_cooldown_after_empty`` to avoid hammering the public lists.
        """
        async with self._ensure_lock:
            current = self.size()
            if current >= min_size:
                return current
            now = time.monotonic()
            if current == 0:
                if now - self._last_refresh < self._cooldown_after_empty:
                    return current
            elif now - self._last_attempt < self.min_refresh_interval:
                return current
            return await self.refresh()

    def refresh_sync(self, max_proxies: Optional[int] = None) -> int:
        """Blocking convenience wrapper for CLI use."""
        return asyncio.run(self.refresh(max_proxies=max_proxies))
