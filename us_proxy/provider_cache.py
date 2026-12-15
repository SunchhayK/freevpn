"""Stale-while-revalidate disk cache, retries and circuit breakers for provider lists.

Provider server lists (VPNGate CSV, the VPNGate mirror pool, the Riseup and
CoopVPN LEAP service documents) are fetched through :func:`fetch_cached`:

* A copy younger than ``ttl`` is served from disk without touching the network.
* A copy older than ``ttl`` but inside the stale-while-revalidate window is
  served immediately while one background thread refreshes it.
* Otherwise the list is fetched synchronously.  When the previous copy carried
  an ``ETag`` or ``Last-Modified`` header, the request is conditional and a
  ``304 Not Modified`` just marks the copy fresh again.
* Transient failures are retried with full-jitter exponential backoff and
  every mirror URL is tried in turn.  When a usable copy already exists the
  fetch fails fast (one round, each URL capped at :data:`STALE_URL_TIMEOUT`
  and the round at :data:`STALE_REFRESH_BUDGET`) and the last good snapshot
  is served instead.
* A per-provider :class:`CircuitBreaker` stops hammering a provider that keeps
  failing; while it is open the last good snapshot is served, or the fetch
  fails immediately if there is none.

The body lives at ``<cache_dir>/<name>`` exactly as before (its mtime is the
fetch time, so older code and tests keep working) and the validators live in
a ``<name>.meta.json`` sidecar.  Standard library only.
"""

from __future__ import annotations

import http.client
import json
import os
import random
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import netio

__all__ = [
    "DEFAULT_SWR_FACTOR",
    "STALE_URL_TIMEOUT",
    "STALE_REFRESH_BUDGET",
    "ENV_SWR",
    "ProviderFetchError",
    "TransientFetchError",
    "CircuitOpenError",
    "FetchResult",
    "DEFAULT_MAX_BYTES",
    "RetryPolicy",
    "DEFAULT_RETRY",
    "CircuitBreaker",
    "CacheEntry",
    "ProviderCache",
    "DiskCache",
    "CachedFetch",
    "http_conditional_fetch",
    "fetch_cached",
    "last_fetch_status",
    "wait_for_revalidations",
]

USER_AGENT = "us-proxy/1.0 (OpenVPN provider client)"
#: Body cap when a caller names none: the largest feed served through this
#: module is the VPNGate CSV.  Callers pass a tighter ``max_bytes`` per feed.
DEFAULT_MAX_BYTES = netio.MAX_CSV_BYTES

#: The stale-while-revalidate window as a multiple of the TTL: a copy up to
#: ``ttl * (1 + DEFAULT_SWR_FACTOR)`` old is served while it is refreshed.
#: Relay lists are re-ranked by live probes before use, so a list a few TTLs
#: old is still a sound starting point and a connect need not wait for it.
DEFAULT_SWR_FACTOR = 3.0

#: When a snapshot already exists, a synchronous refresh gives each URL at
#: most this many seconds ...
STALE_URL_TIMEOUT = 4.0
#: ... and the whole round at most this many, before the snapshot is served.
STALE_REFRESH_BUDGET = 8.0

#: Set to ``0``/``off`` to disable background revalidation (stale copies are
#: then refreshed synchronously, the pre-2.8 behaviour).
ENV_SWR = "US_PROXY_CACHE_SWR"

_META_SUFFIX = ".meta.json"

Fetcher = Callable[[str, float], str]
ConditionalFetcher = Callable[..., "FetchResult"]


class ProviderFetchError(RuntimeError):
    """A provider list could not be fetched (and no snapshot was usable)."""


class TransientFetchError(ProviderFetchError):
    """A network-level or 5xx/429 failure that is worth retrying."""


class CircuitOpenError(ProviderFetchError):
    """The provider's circuit breaker is open and no snapshot exists."""


class _InvalidPayload(ProviderFetchError):
    """The endpoint answered, but the payload failed validation."""


@dataclass(frozen=True)
class FetchResult:
    """One HTTP response: ``status`` is 200 (``text`` set) or 304 (empty)."""

    status: int
    text: str = ""
    etag: str = ""
    last_modified: str = ""
    url: str = ""


def http_conditional_fetch(
    url: str,
    timeout: float,
    *,
    etag: str = "",
    last_modified: str = "",
    user_agent: str = USER_AGENT,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> FetchResult:
    """GET ``url`` with ``If-None-Match`` / ``If-Modified-Since`` when known.

    The body is read through :func:`netio.read_capped`; one larger than
    ``max_bytes`` raises :class:`TransientFetchError` like any other failed
    download, so the cached snapshot (if any) is served instead.
    """
    headers = {"User-Agent": user_agent}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            text = netio.read_capped(response, max_bytes).decode("utf-8", "replace")
            hdrs = getattr(response, "headers", None)
            return FetchResult(
                status=int(getattr(response, "status", 200) or 200),
                text=text,
                etag=str(hdrs.get("ETag") or "") if hdrs is not None else "",
                last_modified=str(hdrs.get("Last-Modified") or "") if hdrs is not None else "",
                url=url,
            )
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            hdrs = exc.headers
            return FetchResult(
                status=304,
                etag=str(hdrs.get("ETag") or etag) if hdrs is not None else etag,
                last_modified=(
                    str(hdrs.get("Last-Modified") or last_modified)
                    if hdrs is not None
                    else last_modified
                ),
                url=url,
            )
        if exc.code >= 500 or exc.code == 429:
            raise TransientFetchError(f"Could not fetch {url}: HTTP {exc.code}") from exc
        raise ProviderFetchError(f"Could not fetch {url}: HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
        raise TransientFetchError(f"Could not fetch {url}: {exc}") from exc


# ---------------------------------------------------------------------------
# retry policy and circuit breaker
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RetryPolicy:
    """Full-jitter exponential backoff: ``uniform(0, min(cap, base * 2**n))``."""

    attempts: int = 3
    base_delay: float = 0.4
    max_delay: float = 4.0

    def delay(self, attempt: int, rng: Optional[random.Random] = None) -> float:
        ceiling = min(self.max_delay, self.base_delay * (2 ** max(0, int(attempt))))
        return (rng or random).uniform(0.0, max(0.0, ceiling))


DEFAULT_RETRY = RetryPolicy()

#: Patched in tests so backoff never really sleeps.
_sleep = time.sleep


class CircuitBreaker:
    """Classic closed / open / half-open breaker for one provider.

    After ``threshold`` consecutive failed fetch rounds the breaker opens for
    ``cooldown`` seconds.  The first call after the cooldown is a half-open
    trial: success closes it, failure re-opens it for another cooldown.
    """

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half-open"

    def __init__(
        self,
        threshold: int = 3,
        cooldown: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.threshold = max(1, int(threshold))
        self.cooldown = max(0.0, float(cooldown))
        self._clock = clock
        self._lock = threading.Lock()
        self._failures = 0
        self._opened_at: Optional[float] = None
        self._trial_in_flight = False
        self.last_error = ""

    @property
    def state(self) -> str:
        with self._lock:
            return self._state_locked()

    def _state_locked(self) -> str:
        if self._opened_at is None:
            return self.CLOSED
        if self._clock() - self._opened_at >= self.cooldown:
            return self.HALF_OPEN
        return self.OPEN

    def allow(self) -> bool:
        """True when a network attempt may go out now."""
        with self._lock:
            state = self._state_locked()
            if state == self.CLOSED:
                return True
            if state == self.HALF_OPEN and not self._trial_in_flight:
                self._trial_in_flight = True
                return True
            return False

    def record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._opened_at = None
            self._trial_in_flight = False
            self.last_error = ""

    def record_failure(self, error: str = "") -> None:
        with self._lock:
            self._failures += 1
            self.last_error = str(error or "")
            half_open = self._opened_at is not None
            if half_open or self._failures >= self.threshold:
                self._opened_at = self._clock()
            self._trial_in_flight = False

    def reset(self) -> None:
        self.record_success()

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            state = self._state_locked()
            retry_in = (
                max(0.0, self.cooldown - (self._clock() - self._opened_at))
                if self._opened_at is not None
                else 0.0
            )
            return {
                "state": state,
                "consecutive_failures": self._failures,
                "retry_in_s": round(retry_in, 1),
                "last_error": self.last_error or None,
            }


# ---------------------------------------------------------------------------
# disk cache
# ---------------------------------------------------------------------------


@dataclass
class CacheEntry:
    name: str
    text: str
    fetched_at: float
    etag: str = ""
    last_modified: str = ""
    url: str = ""

    def age(self, now: Optional[float] = None) -> float:
        return max(0.0, (time.time() if now is None else now) - self.fetched_at)


class ProviderCache:
    """Body files plus ``.meta.json`` validator sidecars in one directory."""

    def __init__(self, cache_dir: Path | str) -> None:
        self.cache_dir = Path(cache_dir).expanduser()

    def path(self, name: str) -> Path:
        return self.cache_dir / name

    def meta_path(self, name: str) -> Path:
        return self.cache_dir / (name + _META_SUFFIX)

    def read(self, name: str) -> Optional[CacheEntry]:
        body = self.path(name)
        try:
            stat = body.stat()
            text = body.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        if not text.strip():
            return None
        meta: Dict[str, Any] = {}
        try:
            raw = json.loads(self.meta_path(name).read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                meta = raw
        except (OSError, ValueError):
            meta = {}
        return CacheEntry(
            name=name,
            text=text,
            fetched_at=stat.st_mtime,
            etag=str(meta.get("etag") or ""),
            last_modified=str(meta.get("last_modified") or ""),
            url=str(meta.get("url") or ""),
        )

    def write(
        self,
        name: str,
        text: str,
        *,
        url: str = "",
        etag: str = "",
        last_modified: str = "",
        mode: Optional[int] = None,
        create_dir: bool = True,
    ) -> bool:
        """Atomically replace the body and sidecar; never raises."""
        body = self.path(name)
        try:
            if create_dir:
                body.parent.mkdir(parents=True, exist_ok=True)
            elif not body.parent.is_dir():
                return False
            tmp = body.with_name(f".{body.name}.{os.getpid()}.{threading.get_ident()}.tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode if mode is not None else 0o644)
            try:
                os.write(fd, text.encode("utf-8"))
            finally:
                os.close(fd)
            if mode is not None:
                os.chmod(str(tmp), mode)
            os.replace(str(tmp), str(body))
            meta = {
                "url": url,
                "etag": etag,
                "last_modified": last_modified,
                "fetched_at": time.time(),
                "bytes": len(text.encode("utf-8")),
            }
            self._write_meta(name, meta)
            return True
        except OSError:
            return False

    def _write_meta(self, name: str, meta: Dict[str, Any]) -> None:
        """Replace the sidecar atomically so readers never see half a JSON file."""
        target = self.meta_path(name)
        tmp = target.with_name(f".{target.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            tmp.write_text(json.dumps(meta, indent=2), encoding="utf-8")
            os.replace(str(tmp), str(target))
        except OSError:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

    def clear(self, name: str) -> bool:
        """Remove a cached body and its sidecar; True when anything was deleted."""
        removed = False
        for target in (self.path(name), self.meta_path(name)):
            try:
                target.unlink()
                removed = True
            except FileNotFoundError:
                continue
            except OSError:
                continue
        return removed

    def touch(self, name: str, *, etag: str = "", last_modified: str = "") -> None:
        """Mark a copy fresh after a ``304 Not Modified``."""
        try:
            os.utime(str(self.path(name)), None)
        except OSError:
            return
        if not (etag or last_modified):
            return
        try:
            meta_file = self.meta_path(name)
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                if not isinstance(meta, dict):
                    meta = {}
            except (OSError, ValueError):
                meta = {}
            if etag:
                meta["etag"] = etag
            if last_modified:
                meta["last_modified"] = last_modified
            meta["fetched_at"] = time.time()
            self._write_meta(name, meta)
        except OSError:
            pass

    def entries(self) -> List[Dict[str, Any]]:
        """Summaries of every cached body (for status output)."""
        rows: List[Dict[str, Any]] = []
        try:
            names = sorted(p.name for p in self.cache_dir.iterdir() if p.is_file())
        except OSError:
            return rows
        for name in names:
            if name.endswith(_META_SUFFIX) or name.startswith(".") or name.endswith("_creds.json"):
                continue
            entry = self.read(name)
            if entry is None:
                continue
            rows.append(
                {
                    "name": name,
                    "age_s": round(entry.age(), 1),
                    "bytes": len(entry.text.encode("utf-8")),
                    "etag": entry.etag or None,
                    "last_modified": entry.last_modified or None,
                    "url": entry.url or None,
                }
            )
        return rows


#: Alias: the cache is a plain on-disk store of provider documents.
DiskCache = ProviderCache


# ---------------------------------------------------------------------------
# fetch orchestration
# ---------------------------------------------------------------------------


@dataclass
class CachedFetch:
    """``source`` is cache, network, revalidated, stale (SWR) or offline."""

    text: str
    source: str
    age_s: float = 0.0
    url: str = ""
    error: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)


_STATUS_LOCK = threading.Lock()
_LAST_STATUS: Dict[str, Dict[str, Any]] = {}
_REVALIDATING: Dict[str, threading.Thread] = {}


def last_fetch_status() -> Dict[str, Dict[str, Any]]:
    """Most recent outcome per cache file path (source, age, error)."""
    with _STATUS_LOCK:
        return {k: dict(v) for k, v in _LAST_STATUS.items()}


def _note(path: Path, result: CachedFetch) -> CachedFetch:
    with _STATUS_LOCK:
        _LAST_STATUS[str(path)] = {
            "source": result.source,
            "age_s": round(result.age_s, 1),
            "url": result.url or None,
            "error": result.error,
            "at": time.time(),
        }
    return result


def wait_for_revalidations(timeout: float = 5.0) -> None:
    """Join in-flight background refreshes (tests and short-lived CLIs)."""
    deadline = time.monotonic() + timeout
    while True:
        with _STATUS_LOCK:
            threads = list(_REVALIDATING.values())
        if not threads:
            return
        for thread in threads:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            thread.join(remaining)


def _swr_enabled() -> bool:
    raw = os.environ.get(ENV_SWR, "").strip().lower()
    return raw not in ("0", "off", "false", "no")


def _attempt_once(
    url: str,
    timeout: float,
    entry: Optional[CacheEntry],
    fetcher: Optional[Fetcher],
    conditional: Optional[ConditionalFetcher],
) -> FetchResult:
    if fetcher is not None:
        return FetchResult(status=200, text=fetcher(url, timeout), url=url)
    fn = conditional or http_conditional_fetch
    # Validators only make sense against the URL that produced them.
    same_url = entry is not None and (not entry.url or entry.url == url)
    return fn(
        url,
        timeout,
        etag=entry.etag if same_url and entry is not None else "",
        last_modified=entry.last_modified if same_url and entry is not None else "",
    )


def _is_transient(exc: BaseException) -> bool:
    if isinstance(exc, _InvalidPayload):
        return False
    if isinstance(exc, TransientFetchError):
        return True
    if isinstance(exc, ProviderFetchError):
        return False
    # Injected fetchers (and vpn_providers' own) raise their own error types
    # for network failures, so anything else is treated as worth retrying.
    return True


def _refresh(
    cache: ProviderCache,
    name: str,
    urls: Sequence[str],
    *,
    timeout: float,
    entry: Optional[CacheEntry],
    fetcher: Optional[Fetcher],
    conditional: Optional[ConditionalFetcher],
    validate: Optional[Callable[[str], None]],
    mode: Optional[int],
    breaker: Optional[CircuitBreaker],
    retry: RetryPolicy,
    write: bool,
    create_dir: bool,
    budget: Optional[float] = None,
) -> CachedFetch:
    """Fetch synchronously; raise the last error when nothing usable remains.

    ``budget`` caps the wall-clock seconds spent across every attempt: each
    request's timeout shrinks to what is left, and once it is spent no further
    URL or retry is tried.
    """
    if breaker is not None and not breaker.allow():
        snap = breaker.snapshot()
        message = (
            f"circuit open after {snap['consecutive_failures']} failures"
            f" (retry in {snap['retry_in_s']:.0f}s): {snap['last_error'] or 'unavailable'}"
        )
        if entry is not None:
            return CachedFetch(entry.text, "offline", entry.age(), entry.url, message, {"circuit": snap})
        raise CircuitOpenError(message)

    attempts = 1 if entry is not None else max(1, int(retry.attempts))
    last_exc: Optional[BaseException] = None
    deadline = None if budget is None else time.monotonic() + max(0.0, float(budget))
    out_of_time = False
    for attempt in range(attempts):
        transient_seen = False
        for url in urls:
            per_try = timeout
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    out_of_time = True
                    break
                per_try = min(timeout, remaining)
            try:
                result = _attempt_once(url, per_try, entry, fetcher, conditional)
                if result.status == 304:
                    if entry is None:
                        raise ProviderFetchError(f"{url} answered 304 without a cached copy")
                    if write:
                        cache.touch(name, etag=result.etag, last_modified=result.last_modified)
                    if breaker is not None:
                        breaker.record_success()
                    return CachedFetch(entry.text, "revalidated", 0.0, url)
                if validate is not None:
                    try:
                        validate(result.text)
                    except Exception as exc:  # validator raises provider-specific errors
                        raise _InvalidPayload(str(exc)) from exc
            except Exception as exc:
                last_exc = exc
                transient_seen = transient_seen or _is_transient(exc)
                continue
            if write:
                cache.write(
                    name,
                    result.text,
                    url=url,
                    etag=result.etag,
                    last_modified=result.last_modified,
                    mode=mode,
                    create_dir=create_dir,
                )
            if breaker is not None:
                breaker.record_success()
            return CachedFetch(result.text, "network", 0.0, url)
        if out_of_time or not transient_seen:
            break
        if attempt + 1 < attempts:
            pause = retry.delay(attempt)
            if deadline is not None and time.monotonic() + pause >= deadline:
                out_of_time = True
                break
            _sleep(pause)

    if last_exc is None and out_of_time:
        err_text = f"refresh budget of {budget:.1f}s spent"
    else:
        err_text = str(last_exc) if last_exc is not None else "no URL to fetch"
    if breaker is not None:
        breaker.record_failure(err_text)
    if entry is not None:
        return CachedFetch(entry.text, "offline", entry.age(), entry.url, err_text)
    if isinstance(last_exc, _InvalidPayload) and last_exc.__cause__ is not None:
        raise last_exc.__cause__
    if last_exc is not None:
        raise last_exc
    raise ProviderFetchError(err_text)


def fetch_cached(
    *,
    cache_dir: Path | str,
    name: str,
    urls: Sequence[str],
    ttl: float,
    timeout: float,
    use_cache: bool = True,
    fetcher: Optional[Fetcher] = None,
    conditional: Optional[ConditionalFetcher] = None,
    validate: Optional[Callable[[str], None]] = None,
    mode: Optional[int] = None,
    swr: Optional[float] = None,
    breaker: Optional[CircuitBreaker] = None,
    retry: Optional[RetryPolicy] = None,
    background: bool = True,
    max_bytes: Optional[int] = None,
    budget: Optional[float] = None,
) -> CachedFetch:
    """Return a provider document, preferring disk, then network, then snapshot.

    ``fetcher`` is a plain ``(url, timeout) -> str`` callable (no conditional
    requests); leave it ``None`` to use ``conditional`` (default
    :func:`http_conditional_fetch`) with ETag / Last-Modified validators.
    ``max_bytes`` caps the body the default conditional fetcher accepts (see
    :mod:`netio`); it is ignored for an injected ``fetcher``/``conditional``.
    ``swr`` is the stale-while-revalidate window in seconds past ``ttl``
    (default ``ttl * DEFAULT_SWR_FACTOR``; ``0`` disables it).
    ``use_cache=False`` bypasses the disk entirely, as before.

    A synchronous refresh that has a snapshot to fall back on is bounded by
    :data:`STALE_URL_TIMEOUT` per URL and :data:`STALE_REFRESH_BUDGET` per
    round (``budget`` overrides the round cap), so a hung endpoint costs a
    few seconds rather than ``timeout`` times the number of mirrors.  Without
    a snapshot ``budget`` (default unbounded) caps every attempt and retry.
    Background revalidation always uses the full ``timeout``.
    """
    url_list = [u for u in urls if u]
    if conditional is None and max_bytes is not None:
        conditional = partial(http_conditional_fetch, max_bytes=int(max_bytes))
    cache = ProviderCache(cache_dir)
    policy = retry or DEFAULT_RETRY
    path = cache.path(name)

    entry = cache.read(name) if use_cache else None
    if entry is not None and validate is not None:
        try:
            validate(entry.text)
        except Exception:
            entry = None

    if entry is not None:
        age = entry.age()
        if age <= ttl:
            return _note(path, CachedFetch(entry.text, "cache", age, entry.url))
        window = ttl * DEFAULT_SWR_FACTOR if swr is None else max(0.0, float(swr))
        circuit_open = breaker is not None and breaker.state == CircuitBreaker.OPEN
        if (
            background
            and window > 0
            and age <= ttl + window
            and _swr_enabled()
            and not circuit_open
        ):
            _spawn_revalidation(
                cache,
                name,
                url_list,
                timeout=timeout,
                entry=entry,
                fetcher=fetcher,
                conditional=conditional,
                validate=validate,
                mode=mode,
                breaker=breaker,
                retry=policy,
            )
            return _note(path, CachedFetch(entry.text, "stale", age, entry.url))

    sync_timeout = timeout
    sync_budget = budget
    if entry is not None:
        sync_timeout = min(timeout, STALE_URL_TIMEOUT)
        sync_budget = STALE_REFRESH_BUDGET if budget is None else budget
    result = _refresh(
        cache,
        name,
        url_list,
        timeout=sync_timeout,
        entry=entry,
        fetcher=fetcher,
        conditional=conditional,
        validate=validate,
        mode=mode,
        breaker=breaker,
        retry=policy,
        write=use_cache,
        create_dir=True,
        budget=sync_budget,
    )
    return _note(path, result)


def _spawn_revalidation(
    cache: ProviderCache,
    name: str,
    urls: Sequence[str],
    **kwargs: Any,
) -> None:
    key = str(cache.path(name))

    def _run() -> None:
        try:
            result = _refresh(cache, name, urls, write=True, create_dir=False, **kwargs)
            _note(cache.path(name), result)
        except Exception as exc:  # background refresh never raises
            with _STATUS_LOCK:
                _LAST_STATUS[key] = {"source": "error", "error": str(exc), "at": time.time()}
        finally:
            with _STATUS_LOCK:
                if _REVALIDATING.get(key) is threading.current_thread():
                    _REVALIDATING.pop(key, None)

    thread = threading.Thread(target=_run, name=f"us-proxy-revalidate-{name}", daemon=True)
    with _STATUS_LOCK:
        running = _REVALIDATING.get(key)
        if running is not None and running.is_alive():
            return
        _REVALIDATING[key] = thread
    thread.start()
