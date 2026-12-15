"""Free US HTTP proxy scraping and asynchronous health checking.

Public proxy lists are volatile: each source is fetched independently so one
dead endpoint cannot take the pool down, results are deduplicated by
``(ip, port)`` and then validated over an HTTP ``CONNECT`` probe with a short
timeout.  Only proxies that answered in time are kept.

Each failure puts a proxy in an exponential backoff window (it sorts behind
healthy proxies until the window ends) and ``max_failures`` evicts it.  An
evicted proxy is also kept out of later refreshes for an exponentially growing
penalty.  With a cache file attached, proxies that worked and active penalties
survive a restart.
"""

from __future__ import annotations

import asyncio
import functools
import ipaddress
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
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
    "public_proxy_host",
    "proxyscrape_url",
    "geonode_url",
    "fetch_proxyscrape",
    "fetch_monosans",
    "fetch_geonode",
    "dedupe",
    "check_proxy",
    "cache_file",
    "read_cache",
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
CACHE_VERSION = 1
CACHE_MAX_AGE = 6 * 3600.0
BACKOFF_BASE = 2.0
BACKOFF_MAX = 120.0
PENALTY_BASE = 60.0
PENALTY_MAX = 3600.0
CACHE_SAVE_INTERVAL = 60.0


def cache_file(state_dir: str | Path, country: str = "US") -> Path:
    """Per-country pool cache path inside ``state_dir``."""
    code = geo.normalize_country(country).lower()
    return Path(state_dir).expanduser() / f"pool-cache-{code}.json"


def read_cache(path: str | Path) -> Dict[str, Any]:
    """Return the parsed cache file, or ``{}`` when absent or invalid."""
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or data.get("version") != CACHE_VERSION:
        return {}
    return data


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
    successes: int = 0
    # ``time.monotonic()`` deadline of the current failure backoff window.
    backoff_until: float = 0.0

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
            "successes": self.successes,
        }

    def in_backoff(self, now: Optional[float] = None) -> bool:
        return self.backoff_until > (time.monotonic() if now is None else now)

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


def public_proxy_host(host: str) -> Optional[str]:
    """Canonical form of ``host`` when it is a public IP literal, else None.

    Public lists are untrusted input: an entry such as ``127.0.0.1:9051`` or
    ``169.254.169.254:80`` would make the health probe (and later every
    request) connect from this machine into itself or its network.  Host
    names are dropped too, since resolving them would be the same problem one
    step removed.
    """
    text = (host or "").strip().strip("[]")
    try:
        address = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    if not address.is_global or address.is_multicast:
        return None
    return str(address)


def parse_proxy_line(line: str, source: str = "", public_only: bool = True) -> Optional[Proxy]:
    """Parse ``host:port`` (optionally ``scheme://host:port``).

    Entries whose host is not a public IP literal are dropped (see
    :func:`public_proxy_host`) unless ``public_only`` is False, which only
    key lookups of proxies already in the pool use.
    """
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
    if not public_only:
        return Proxy(host=host.strip("[]"), port=port, source=source)
    public = public_proxy_host(host)
    if public is None:
        return None
    return Proxy(host=public, port=port, source=source)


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
        public = public_proxy_host(host) if isinstance(host, str) else None
        if public is None:
            continue
        raw_port = item.get("port")
        if raw_port is None:
            continue
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue
        proxies.append(Proxy(host=public, port=port, source="monosans"))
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
        parsed = parse_proxy_line(proxy, public_only=False)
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
        cache_path: Optional[str | Path] = None,
        cache_max_age: float = CACHE_MAX_AGE,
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
        # ``(host, port) -> (wall-clock until, strikes)`` for evicted proxies.
        self._penalties: Dict[Tuple[str, int], Tuple[float, int]] = {}
        self.backoff_base = BACKOFF_BASE
        self.backoff_max = BACKOFF_MAX
        self.penalty_base = PENALTY_BASE
        self.penalty_max = PENALTY_MAX
        self.cache_max_age = cache_max_age
        self.cache_path: Optional[Path] = None
        self._last_save: float = 0.0
        if cache_path is not None:
            self.attach_cache(cache_path)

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
        """Return up to ``limit`` live proxies for upstream failover.

        Proxies inside a backoff window sort last, so they are only offered
        when there are not enough healthy ones.
        """
        return self._live()[: max(0, limit)]

    def _find(self, proxy: Proxy | str | Tuple[str, int]) -> Optional[Proxy]:
        key = _proxy_key(proxy)
        if key is None:
            return None
        return next((live for live in self._proxies if live.key == key), None)

    def mark_failed(self, proxy: Proxy | str | Tuple[str, int]) -> None:
        """Record one failure, evicting only after ``max_failures``.

        Every failure opens a backoff window of ``backoff_base * 2**(n-1)``
        seconds (capped at ``backoff_max``) during which the proxy sorts
        behind healthy ones.  Eviction adds a refresh penalty that doubles
        with each eviction, so a flapping proxy is re-admitted ever later.
        """
        candidate = self._find(proxy)
        if candidate is None:
            # Stale report (the proxy already left the pool): nothing to do.
            return
        key = candidate.key
        candidate.failures += 1
        delay = min(self.backoff_max, self.backoff_base * 2 ** (candidate.failures - 1))
        candidate.backoff_until = time.monotonic() + delay
        if candidate.failures < self.max_failures:
            return
        self._dead.add(key)
        self._proxies = [live for live in self._proxies if live.key != key]
        _, strikes = self._penalties.get(key, (0.0, 0))
        strikes += 1
        penalty = min(self.penalty_max, self.penalty_base * 2 ** (strikes - 1))
        self._penalties[key] = (time.time() + penalty, strikes)
        self._maybe_save()

    def mark_success(self, proxy: Proxy | str | Tuple[str, int]) -> None:
        """Reset the failure count and backoff of a proxy that just worked."""
        candidate = self._find(proxy)
        if candidate is None:
            return
        candidate.failures = 0
        candidate.backoff_until = 0.0
        candidate.successes += 1
        self._penalties.pop(candidate.key, None)
        self._maybe_save()

    def penalized(self, proxy: Proxy | str | Tuple[str, int]) -> bool:
        key = _proxy_key(proxy)
        entry = self._penalties.get(key) if key is not None else None
        return bool(entry and entry[0] > time.time())

    def health(self) -> List[Dict[str, Any]]:
        """Per-proxy health rows (live proxies, best first)."""
        now = time.monotonic()
        rows = []
        for proxy in self._live():
            row = proxy.to_dict()
            row["backoff"] = round(max(0.0, proxy.backoff_until - now), 1)
            rows.append(row)
        return rows

    def _live(self) -> List[Proxy]:
        now = time.monotonic()
        live = [proxy for proxy in self._proxies if proxy.key not in self._dead]
        live.sort(
            key=lambda proxy: (
                proxy.in_backoff(now),
                proxy.failures,
                proxy.latency if proxy.latency is not None else 99.0,
            )
        )
        return live

    # -- persistence ------------------------------------------------------

    def attach_cache(self, path: str | Path, load: bool = True) -> int:
        """Use ``path`` as the cache file; load it when ``load`` (returns count)."""
        self.cache_path = Path(path).expanduser()
        return self.load_cache() if load else 0

    def load_cache(self) -> int:
        """Load cached proxies (if the pool is empty) and active penalties."""
        if self.cache_path is None:
            return 0
        data = read_cache(self.cache_path)
        if not data or str(data.get("country", "")).upper() != self.country:
            return 0
        now = time.time()
        penalties = data.get("penalties")
        if isinstance(penalties, dict):
            for address, entry in penalties.items():
                key = _proxy_key(str(address))
                if key is None or not isinstance(entry, dict):
                    continue
                try:
                    until = float(entry.get("until", 0))
                    strikes = int(entry.get("strikes", 1))
                except (TypeError, ValueError):
                    continue
                if until > now:
                    self._penalties[key] = (until, max(1, strikes))
        try:
            saved_at = float(data.get("saved_at", 0))
        except (TypeError, ValueError):
            saved_at = 0.0
        rows = data.get("proxies")
        if self._proxies or now - saved_at > self.cache_max_age or not isinstance(rows, list):
            return 0
        loaded: List[Proxy] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            proxy = parse_proxy_line(f"{row.get('host', '')}:{row.get('port', '')}", "cache")
            if proxy is None or self.penalized(proxy):
                continue
            latency = row.get("latency")
            proxy.latency = float(latency) if isinstance(latency, (int, float)) else None
            successes = row.get("successes")
            proxy.successes = int(successes) if isinstance(successes, int) else 0
            loaded.append(proxy)
        self._proxies = dedupe(loaded)[: self.max_proxies]
        self._index = 0
        return len(self._proxies)

    def save_cache(self) -> bool:
        """Atomically write live proxies and active penalties to the cache."""
        if self.cache_path is None:
            return False
        now = time.time()
        payload = {
            "version": CACHE_VERSION,
            "country": self.country,
            "saved_at": round(now, 3),
            "proxies": [
                {
                    "host": proxy.host,
                    "port": proxy.port,
                    "source": proxy.source,
                    "latency": proxy.latency,
                    "successes": proxy.successes,
                }
                for proxy in self._live()
                if proxy.failures < self.max_failures
            ],
            "penalties": {
                f"{host}:{port}": {"until": round(until, 3), "strikes": strikes}
                for (host, port), (until, strikes) in self._penalties.items()
                if until > now
            },
        }
        temporary = self.cache_path.with_name(self.cache_path.name + ".tmp")
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            os.replace(temporary, self.cache_path)
        except OSError:
            return False
        self._last_save = time.monotonic()
        return True

    def _maybe_save(self) -> None:
        if self.cache_path is None:
            return
        if time.monotonic() - self._last_save >= CACHE_SAVE_INTERVAL:
            self.save_cache()

    async def revalidate(self) -> int:
        """Re-probe the current proxies (e.g. loaded from cache); drop dead ones."""
        current = list(self._proxies)
        if not current:
            return 0
        semaphore = asyncio.Semaphore(self.concurrency)
        checked = await asyncio.gather(
            *(self._check(proxy, semaphore) for proxy in current)
        )
        dead = {proxy.key for proxy, ok in zip(current, checked) if ok is None}
        self._proxies = [proxy for proxy in self._proxies if proxy.key not in dead]
        self._index = 0
        return len(self._proxies)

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

            # Proxies that already carried traffic are re-validated first, even
            # when the public lists dropped them; penalised ones sit out.
            retained = [
                Proxy(proxy.host, proxy.port, proxy.source, successes=proxy.successes)
                for proxy in self._proxies
                if proxy.successes > 0 or proxy.source == "cache"
            ]
            candidates = [
                proxy
                for proxy in dedupe(retained + collected)
                if not self.penalized(proxy)
            ][:candidate_limit]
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
            if self._proxies:
                self.save_cache()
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
