"""Shared relay latency probing, latency ranking, and cross-provider rotation.

Used by the Linux gateway, the macOS backend, the provider aggregator and the
CLI so every surface picks the same lowest-latency provider for a country:

* :func:`probe_server_latency` times one TCP connect, or one OpenVPN
  ``P_CONTROL_HARD_RESET_CLIENT_V2`` datagram round trip for UDP relays.
* :func:`probe_servers` samples a few relays per provider in parallel and
  memoizes results in a :class:`LatencyCache`.  ``max_wait``, ``cancel_event``
  and ``min_reachable`` let a connect stop waiting on dead relays.
* :func:`load_disk_cache` / :func:`save_disk_cache` carry measurements across
  short-lived CLI processes (opt-in; nothing touches the disk otherwise).
* :func:`rank_servers_by_latency` orders candidates by health, rotation
  history, then measured (or reported) latency.
* :func:`build_provider_batches` spreads connect attempts across providers.
* :func:`summarize_country_providers` reports per-provider latency for a country.

Standard library only.  Nothing here opens a socket unless a probe is asked
for, and every probe entry point accepts an injectable ``prober`` for tests.
"""

from __future__ import annotations

import base64
import binascii
import concurrent.futures
import dataclasses
import inspect
import json
import os
import re
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

__all__ = [
    "DEFAULT_PROBE_TIMEOUT",
    "DEFAULT_CACHE_TTL",
    "DEFAULT_MAX_PER_PROVIDER",
    "DEFAULT_MAX_WORKERS",
    "REPUTATION_TIE_MS",
    "PREFERRED_AUTO_PROVIDERS",
    "ProbeResult",
    "LatencyCache",
    "DEFAULT_CACHE",
    "DEFAULT_DISK_CACHE_PATH",
    "LATENCY_CACHE_ENV",
    "disk_cache_path",
    "load_disk_cache",
    "save_disk_cache",
    "server_probe_key",
    "server_has_tls_key",
    "probe_server_latency",
    "probe_servers",
    "effective_latency",
    "rank_servers_by_latency",
    "build_provider_batches",
    "rotation_exclusions",
    "pick_country_probe_targets",
    "summarize_country_providers",
    "enrich_server_dict",
]

DEFAULT_PROBE_TIMEOUT = 1.5
DEFAULT_CACHE_TTL = 90.0
DEFAULT_MAX_PER_PROVIDER = 4
#: Probes are pure socket waits, not CPU work, so a wide pool costs little.
DEFAULT_MAX_WORKERS = 24
#: Where :func:`save_disk_cache` keeps measurements between CLI runs.
DEFAULT_DISK_CACHE_PATH = Path.home() / ".us-proxy" / "latency_cache.json"
#: Overrides :data:`DEFAULT_DISK_CACHE_PATH`.
LATENCY_CACHE_ENV = "US_PROXY_LATENCY_CACHE"
#: Most entries written to disk; the newest measurements are kept.
DISK_CACHE_MAX_ENTRIES = 1024
#: Width of the latency buckets inside which connect history breaks ties
#: when ``rank_servers_by_latency(reputation=...)`` is enabled.
REPUTATION_TIE_MS = 20
PREFERRED_AUTO_PROVIDERS = ("riseup", "coopvpn")

#: OpenVPN control-channel hard-reset header byte, client -> server, V2.
_P_CONTROL_HARD_RESET_CLIENT_V2 = b"\x38"

_UNKNOWN_MS = 1 << 30
_TLS_KEY_TAGS = ("<tls-auth>", "<tls-crypt>", "<tls-crypt-v2>")
_REMOTE_RE = re.compile(r"^[ \t]*remote[ \t]+(\S+)(?:[ \t]+(\d+))?(?:[ \t]+(\S+))?", re.MULTILINE)
_PROTO_RE = re.compile(r"^[ \t]*proto[ \t]+(\S+)", re.MULTILINE)

ProbeKey = Tuple[str, int, str]
Prober = Callable[..., Any]


@dataclass(frozen=True)
class ProbeResult:
    """One latency measurement.

    ``reachable`` is ``True`` for a live response, ``False`` for a timeout or
    error, and ``None`` when the relay cannot be probed without its keys
    (HMAC-protected UDP).  ``latency_ms`` is ``>= 1`` when reachable.
    """

    ip: str
    port: int
    proto: str
    reachable: Optional[bool]
    latency_ms: Optional[int]
    measured_at: float

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def _cache_key(ip: str, port: Any, proto: str) -> ProbeKey:
    try:
        port_num = int(port)
    except (TypeError, ValueError):
        port_num = 0
    return (str(ip or ""), port_num, _normalize_proto(proto))


def _normalize_proto(proto: Any) -> str:
    text = str(proto or "udp").strip().lower()
    if text.startswith("tcp"):
        return "tcp"
    if text.startswith("udp"):
        return "udp"
    return text or "udp"


class LatencyCache:
    """Thread-safe in-memory TTL cache of :class:`ProbeResult` keyed by endpoint."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._items: Dict[ProbeKey, ProbeResult] = {}

    def get(
        self, ip: str, port: Any, proto: str, ttl: float = DEFAULT_CACHE_TTL
    ) -> Optional[ProbeResult]:
        key = _cache_key(ip, port, proto)
        with self._lock:
            hit = self._items.get(key)
            if hit is None:
                return None
            if ttl is not None and ttl >= 0 and time.time() - hit.measured_at > ttl:
                self._items.pop(key, None)
                return None
            return hit

    def put(self, result: ProbeResult) -> None:
        key = _cache_key(result.ip, result.port, result.proto)
        with self._lock:
            self._items[key] = result

    def snapshot(self, ttl: float = DEFAULT_CACHE_TTL) -> Dict[ProbeKey, ProbeResult]:
        now = time.time()
        with self._lock:
            return {
                key: res
                for key, res in self._items.items()
                if ttl is None or ttl < 0 or now - res.measured_at <= ttl
            }

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def merge(self, results: Iterable[ProbeResult]) -> int:
        """Add ``results`` where they are newer than what is held; returns the count."""
        added = 0
        with self._lock:
            for res in results:
                key = _cache_key(res.ip, res.port, res.proto)
                held = self._items.get(key)
                if held is None or res.measured_at > held.measured_at:
                    self._items[key] = res
                    added += 1
        return added

    def load(self, path: Optional[Path | str] = None, ttl: float = DEFAULT_CACHE_TTL) -> int:
        """Merge measurements younger than ``ttl`` from ``path``; never raises.

        Returns how many entries were added.  A missing, unreadable or
        malformed file adds nothing.
        """
        return self.merge(_read_disk_entries(disk_cache_path(path), ttl))

    def save(self, path: Optional[Path | str] = None, ttl: float = DEFAULT_CACHE_TTL) -> bool:
        """Atomically write fresh measurements to ``path``; never raises.

        Fresh entries already on disk (another process's probes) are kept
        unless this cache holds a newer measurement of the same relay.
        """
        target = disk_cache_path(path)
        merged: Dict[ProbeKey, ProbeResult] = {}
        for res in _read_disk_entries(target, ttl):
            merged[_cache_key(res.ip, res.port, res.proto)] = res
        for key, res in self.snapshot(ttl).items():
            held = merged.get(key)
            if held is None or res.measured_at >= held.measured_at:
                merged[key] = res
        newest = sorted(merged.values(), key=lambda r: r.measured_at, reverse=True)
        payload = {
            "version": 1,
            "saved_at": time.time(),
            "entries": [r.to_dict() for r in newest[:DISK_CACHE_MAX_ENTRIES]],
        }
        return _write_atomic(target, json.dumps(payload, separators=(",", ":")))


DEFAULT_CACHE = LatencyCache()


# ---------------------------------------------------------------------------
# disk persistence (opt-in)
# ---------------------------------------------------------------------------


def disk_cache_path(path: Optional[Path | str] = None) -> Path:
    """``path``, else ``$US_PROXY_LATENCY_CACHE``, else the default location."""
    if path is not None and str(path).strip():
        return Path(path).expanduser()
    env = os.environ.get(LATENCY_CACHE_ENV, "").strip()
    if env:
        return Path(env).expanduser()
    return DEFAULT_DISK_CACHE_PATH


def _entry_from_dict(raw: Any) -> Optional[ProbeResult]:
    if not isinstance(raw, dict):
        return None
    try:
        ip = str(raw.get("ip") or "").strip()
        port = int(raw["port"])
        proto = _normalize_proto(raw.get("proto"))
        measured_at = float(raw["measured_at"])
    except (KeyError, TypeError, ValueError):
        return None
    reachable = raw.get("reachable")
    if reachable is not None and not isinstance(reachable, bool):
        return None
    latency_ms = raw.get("latency_ms")
    if latency_ms is not None:
        if isinstance(latency_ms, bool) or not isinstance(latency_ms, (int, float)):
            return None
        latency_ms = max(1, int(latency_ms))
    if not ip or port <= 0 or measured_at != measured_at:
        return None
    if reachable is True and latency_ms is None:
        return None
    return ProbeResult(ip, port, proto, reachable, latency_ms if reachable else None, measured_at)


def _read_disk_entries(path: Path, ttl: float) -> List[ProbeResult]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return []
    rows = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []
    now = time.time()
    fresh: List[ProbeResult] = []
    for raw in rows:
        res = _entry_from_dict(raw)
        if res is None:
            continue
        age = now - res.measured_at
        # A future timestamp (clock skew, a forged file) is not trusted either.
        if age < -5 or (ttl is not None and ttl >= 0 and age > ttl):
            continue
        fresh.append(res)
    return fresh


def _write_atomic(path: Path, text: str) -> bool:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, text.encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(str(tmp), str(path))
        return True
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        return False


def load_disk_cache(
    cache: Optional[LatencyCache] = None,
    path: Optional[Path | str] = None,
    ttl: float = DEFAULT_CACHE_TTL,
) -> int:
    """Seed ``cache`` (default :data:`DEFAULT_CACHE`) from disk; never raises.

    For short-lived processes such as one ``us-proxy vpn start``: a relay
    probed by the previous run inside ``ttl`` is not probed again.
    """
    store = DEFAULT_CACHE if cache is None else cache
    try:
        return store.load(path, ttl)
    except Exception:
        return 0


def save_disk_cache(
    cache: Optional[LatencyCache] = None,
    path: Optional[Path | str] = None,
    ttl: float = DEFAULT_CACHE_TTL,
) -> bool:
    """Persist ``cache`` (default :data:`DEFAULT_CACHE`) to disk; never raises."""
    store = DEFAULT_CACHE if cache is None else cache
    try:
        return store.save(path, ttl)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# server introspection (never triggers lazy config fetches)
# ---------------------------------------------------------------------------


def _relay_key(server: Any) -> str:
    return str(getattr(server, "ip", "") or getattr(server, "hostname", "") or "")


def _provider_of(server: Any) -> str:
    return str(getattr(server, "provider", "") or "vpngate").strip().lower()


def _provider_name_of(server: Any) -> str:
    return str(getattr(server, "provider_name", "") or _provider_of(server))


def _reported_ping(server: Any) -> int:
    for attr in ("ping_ms", "ping"):
        value = getattr(server, attr, None)
        if value is None:
            continue
        try:
            num = int(float(value))
        except (TypeError, ValueError):
            continue
        return max(0, num)
    return 0


def _speed_of(server: Any) -> float:
    try:
        return float(getattr(server, "speed_mbps", 0.0) or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _cached_config(server: Any) -> str:
    """Return a config already held in memory; '' when it would need a fetch."""
    if "config_ovpn" in getattr(server, "__dict__", {}) or hasattr(type(server), "config_ovpn"):
        return str(getattr(server, "config_ovpn", "") or "")
    cached = getattr(server, "__dict__", {}).get("config")
    if isinstance(cached, str) and cached:
        return cached
    blob = getattr(server, "config_base64", "")
    if isinstance(blob, str) and blob:
        compact = "".join(blob.split())
        if compact:
            compact += "=" * (-len(compact) % 4)
            try:
                return base64.b64decode(compact, validate=False).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                return ""
    return ""


def server_probe_key(server: Any) -> ProbeKey:
    """``(ip_or_host, port, proto)`` for a ``VpnServer`` or ``VpnGateServer``."""
    host = _relay_key(server)
    has_port = "port" in getattr(server, "__dict__", {}) or hasattr(type(server), "port")
    if has_port:
        return _cache_key(host, getattr(server, "port", 1194) or 1194, getattr(server, "proto", "udp"))
    # VPNGate CSV rows carry the endpoint only inside the (local) base64 profile.
    cfg = _cached_config(server)
    port: Any = 1194
    proto = "udp"
    if cfg:
        remote = _REMOTE_RE.search(cfg)
        if remote:
            if remote.group(2):
                port = remote.group(2)
            if remote.group(3):
                proto = remote.group(3)
        proto_line = _PROTO_RE.search(cfg)
        if proto_line and not (remote and remote.group(3)):
            proto = proto_line.group(1)
    return _cache_key(host, port, proto)


def server_has_tls_key(server: Any) -> bool:
    """True when the cached profile carries a tls-auth / tls-crypt HMAC key."""
    cfg = _cached_config(server)
    return any(tag in cfg for tag in _TLS_KEY_TAGS)


# ---------------------------------------------------------------------------
# probing
# ---------------------------------------------------------------------------


def _bind_source(sock: socket.socket, source_ip: Optional[str]) -> None:
    if not source_ip:
        return
    try:
        sock.bind((source_ip, 0))
    except OSError:
        pass


def probe_server_latency(
    ip: str,
    port: int,
    proto: str,
    *,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    source_ip: Optional[str] = None,
    has_tls_key: bool = False,
) -> ProbeResult:
    """Measure one relay's round trip; never raises.

    TCP relays are timed with a plain connect.  UDP relays get the same
    14-byte hard-reset datagram the backend's reachability probe sends; any
    reply proves the port is live.  A UDP relay that requires a tls-auth /
    tls-crypt HMAC silently drops unsigned packets, so it is reported as
    unprobeable (``reachable=None``) instead of falsely unreachable.
    """
    kind = _normalize_proto(proto)
    key = _cache_key(ip, port, kind)
    if kind == "udp" and has_tls_key:
        return ProbeResult(key[0], key[1], kind, None, None, time.time())

    if kind == "tcp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            _bind_source(sock, source_ip)
            started = time.monotonic()
            sock.connect((ip, int(port)))
            elapsed = time.monotonic() - started
            return ProbeResult(key[0], key[1], kind, True, max(1, round(elapsed * 1000)), time.time())
        except (OSError, ValueError, OverflowError):
            return ProbeResult(key[0], key[1], kind, False, None, time.time())
        finally:
            sock.close()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        _bind_source(sock, source_ip)
        packet = _P_CONTROL_HARD_RESET_CLIENT_V2 + os.urandom(8) + b"\x00\x00\x00\x00\x00"
        started = time.monotonic()
        sock.sendto(packet, (ip, int(port)))
        data, _addr = sock.recvfrom(2048)
        elapsed = time.monotonic() - started
        if data:
            return ProbeResult(key[0], key[1], kind, True, max(1, round(elapsed * 1000)), time.time())
        return ProbeResult(key[0], key[1], kind, False, None, time.time())
    except (OSError, ValueError, OverflowError):
        return ProbeResult(key[0], key[1], kind, False, None, time.time())
    finally:
        sock.close()


def _accepts_probe_kwargs(fn: Prober) -> bool:
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return True
    names = {p.name for p in params}
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params):
        return True
    return {"timeout", "source_ip", "has_tls_key"} <= names


def _coerce_result(key: ProbeKey, raw: Any) -> ProbeResult:
    now = time.time()
    if isinstance(raw, ProbeResult):
        return ProbeResult(key[0], key[1], key[2], raw.reachable, raw.latency_ms, raw.measured_at or now)
    if isinstance(raw, bool):
        return ProbeResult(key[0], key[1], key[2], raw, None, now)
    if isinstance(raw, (int, float)) and raw > 0:
        return ProbeResult(key[0], key[1], key[2], True, max(1, int(round(raw))), now)
    if raw is None:
        return ProbeResult(key[0], key[1], key[2], None, None, now)
    return ProbeResult(key[0], key[1], key[2], False, None, now)


def _select_probe_candidates(
    servers: Iterable[Any],
    *,
    max_per_provider: Optional[int],
    bad_servers: Iterable[str],
) -> List[Tuple[ProbeKey, Any]]:
    bad = set(bad_servers or ())
    groups: Dict[str, List[Any]] = {}
    for srv in servers:
        if srv is None:
            continue
        groups.setdefault(_provider_of(srv), []).append(srv)
    selected: List[Tuple[ProbeKey, Any]] = []
    seen = set()
    for group in groups.values():
        healthy = [s for s in group if _relay_key(s) not in bad]
        demoted = [s for s in group if _relay_key(s) in bad]
        taken = 0
        for srv in healthy + demoted:
            if max_per_provider and max_per_provider > 0 and taken >= max_per_provider:
                break
            key = server_probe_key(srv)
            if not key[0] or not key[1] or key in seen:
                continue
            seen.add(key)
            selected.append((key, srv))
            taken += 1
    return selected


def probe_servers(
    servers: Iterable[Any],
    *,
    max_per_provider: Optional[int] = DEFAULT_MAX_PER_PROVIDER,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
    source_ip: Optional[str] = None,
    bad_servers: Iterable[str] = (),
    cache: Optional[LatencyCache] = None,
    cache_ttl: float = DEFAULT_CACHE_TTL,
    force: bool = False,
    prober: Optional[Prober] = None,
    max_wait: Optional[float] = None,
    cancel_event: Optional[threading.Event] = None,
    min_reachable: Optional[int] = None,
) -> Dict[ProbeKey, ProbeResult]:
    """Probe up to ``max_per_provider`` relays per provider in parallel.

    Healthy relays are sampled before ``bad_servers``.  Cached results inside
    ``cache_ttl`` are reused unless ``force``; fresh results are written back
    into ``cache``.  Returns results for every selected relay, unless one of
    these stops the wait early:

    * ``max_wait``: wall-clock seconds for the whole call;
    * ``cancel_event``: set it (on disconnect, say) to return at once;
    * ``min_reachable``: return once that many relays (cached hits included)
      have answered, since the fastest answer first.

    Relays still in flight at that point are left out of the result and the
    cache, so they rank as unmeasured rather than dead; their sockets close
    on their own ``timeout``.
    """
    selected = _select_probe_candidates(
        servers, max_per_provider=max_per_provider, bad_servers=bad_servers
    )
    results: Dict[ProbeKey, ProbeResult] = {}
    misses: List[Tuple[ProbeKey, Any]] = []
    for key, srv in selected:
        if cache is not None and not force:
            hit = cache.get(*key, ttl=cache_ttl)
            if hit is not None:
                results[key] = hit
                continue
        misses.append((key, srv))
    if not misses:
        return results
    if cancel_event is not None and cancel_event.is_set():
        return results

    fn: Prober = prober if prober is not None else probe_server_latency
    with_kwargs = _accepts_probe_kwargs(fn)

    def _run(item: Tuple[ProbeKey, Any]) -> Tuple[ProbeKey, ProbeResult]:
        key, srv = item
        try:
            if with_kwargs:
                raw = fn(
                    key[0],
                    key[1],
                    key[2],
                    timeout=timeout,
                    source_ip=source_ip,
                    has_tls_key=server_has_tls_key(srv),
                )
            else:
                raw = fn(key[0], key[1], key[2])
        except Exception:
            raw = None
        return key, _coerce_result(key, raw)

    workers = max(1, min(DEFAULT_MAX_WORKERS, len(misses)))
    early_exit = max_wait is not None or cancel_event is not None or bool(min_reachable)
    if not early_exit:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for key, res in pool.map(_run, misses):
                results[key] = res
                if cache is not None:
                    cache.put(res)
        return results

    deadline = None if max_wait is None else time.monotonic() + max(0.0, float(max_wait))
    wanted_live = int(min_reachable) if min_reachable and min_reachable > 0 else 0
    live = sum(1 for r in results.values() if r.reachable is True)
    if wanted_live and live >= wanted_live:
        return results  # cached hits already answer the question
    pool = concurrent.futures.ThreadPoolExecutor(
        max_workers=workers, thread_name_prefix="us-proxy-probe"
    )
    try:
        pending = {pool.submit(_run, item) for item in misses}
        while pending:
            if wanted_live and live >= wanted_live:
                break
            if cancel_event is not None and cancel_event.is_set():
                break
            wait_for: Optional[float] = None
            if deadline is not None:
                wait_for = deadline - time.monotonic()
                if wait_for <= 0:
                    break
            if cancel_event is not None:
                # Poll so a cancel is noticed within ~50 ms.
                wait_for = 0.05 if wait_for is None else min(wait_for, 0.05)
            finished, pending = concurrent.futures.wait(
                pending, timeout=wait_for, return_when=concurrent.futures.FIRST_COMPLETED
            )
            for future in finished:
                key, res = future.result()
                results[key] = res
                if cache is not None:
                    cache.put(res)
                if res.reachable is True:
                    live += 1
    finally:
        # Queued probes are dropped; running ones end on their own timeout.
        pool.shutdown(wait=False, cancel_futures=True)
    return results


# ---------------------------------------------------------------------------
# ranking
# ---------------------------------------------------------------------------


def _probe_for(server: Any, probes: Optional[Dict[ProbeKey, ProbeResult]]) -> Optional[ProbeResult]:
    if not probes:
        return None
    return probes.get(server_probe_key(server))


def effective_latency(server: Any, probe: Optional[ProbeResult]) -> Tuple[int, int]:
    """``(tier, ms)``: 0 measured, 1 reported ping, 2 unknown, 3 measured unreachable."""
    if probe is not None:
        if probe.reachable is True and probe.latency_ms is not None and probe.latency_ms > 0:
            return (0, int(probe.latency_ms))
        if probe.reachable is False:
            return (3, _UNKNOWN_MS)
    reported = _reported_ping(server)
    if reported > 0:
        return (1, reported)
    return (2, _UNKNOWN_MS)


def _provider_pref(provider: str, preferred: Sequence[str]) -> int:
    return preferred.index(provider) if provider in preferred else len(preferred)


def rank_servers_by_latency(
    servers: Iterable[Any],
    *,
    probes: Optional[Dict[ProbeKey, ProbeResult]] = None,
    bad_servers: Iterable[str] = (),
    provider_explicit: bool = False,
    preferred_providers: Sequence[str] = PREFERRED_AUTO_PROVIDERS,
    deprioritize_relays: Iterable[str] = (),
    deprioritize_providers: Iterable[str] = (),
    use_reported_ping: bool = True,
    reputation: Any = None,
) -> List[Any]:
    """Order candidates: healthy, not-yet-rotated, then lowest latency first.

    Sort key (stable, so full ties keep input order): bad relay, rotated relay,
    rotated provider (Auto only), latency tier, latency ms, provider preference
    (Auto only).  ``use_reported_ping=False`` ignores provider-reported pings
    so unmeasured relays fall back to provider preference alone.

    ``reputation`` opts in to connect-history tiebreaking: ``True`` uses the
    default :mod:`us_proxy.scoring` store, a ``ReputationStore`` uses that
    store, ``False`` disables it, and ``None`` (default) enables it only when
    ``US_PROXY_REPUTATION=1``.  Latencies are then compared in
    :data:`REPUTATION_TIE_MS` buckets and a relay's success-rate lift over its
    provider prior breaks ties inside a bucket (and among unmeasured relays,
    ahead of provider preference).  Relays without history have a lift of 0,
    so with no history the order is exactly the same as without it.
    """
    bad = set(bad_servers or ())
    dep_relays = set(deprioritize_relays or ())
    dep_provs = {str(p).lower() for p in (deprioritize_providers or ())}
    preferred = tuple(preferred_providers or ())
    items = list(servers)

    lifts: Dict[int, float] = {}
    store = _resolve_reputation(reputation)
    if store is not None:
        try:
            lifts = {id(srv): float(store.lift(srv)) for srv in items}
        except Exception:
            lifts = {}
        if not any(lifts.values()):
            lifts = {}

    def key(srv: Any) -> Tuple[int, ...]:
        relay = _relay_key(srv)
        prov = _provider_of(srv)
        tier, ms = effective_latency(srv, _probe_for(srv, probes))
        if tier == 1 and not use_reported_ping:
            tier, ms = 2, _UNKNOWN_MS
        head = (
            1 if relay in bad else 0,
            1 if relay in dep_relays else 0,
            1 if (not provider_explicit and prov in dep_provs) else 0,
            tier,
        )
        pref = 0 if provider_explicit else _provider_pref(prov, preferred)
        if lifts:
            # Bucketing is monotonic in ms, so equal lifts reproduce the plain order.
            lift_rank = -int(round(lifts.get(id(srv), 0.0) * 10000))
            return head + (ms // REPUTATION_TIE_MS, lift_rank, ms, pref)
        return head + (ms, pref)

    return sorted(items, key=key)


def _resolve_reputation(reputation: Any) -> Any:
    """Map the ``reputation`` argument to a store with ``lift()`` or ``None``."""
    if reputation is False:
        return None
    if reputation is None or reputation is True:
        from . import scoring

        if reputation is None and not scoring.enabled_by_env():
            return None
        return scoring.default_store()
    return reputation if hasattr(reputation, "lift") else None


def build_provider_batches(
    ordered_servers: Sequence[Any],
    *,
    max_attempts: int = 3,
    stride: int = 4,
) -> List[List[Any]]:
    """Round-robin connect attempts across providers in ranked order.

    Providers are visited in order of first appearance (each provider's best
    relay), and each round advances ``stride`` relays within a provider since
    one profile merges up to that many remotes.
    """
    groups: Dict[str, List[Any]] = {}
    for srv in ordered_servers:
        groups.setdefault(_provider_of(srv), []).append(srv)
    step = max(1, int(stride))
    offsets = {prov: 0 for prov in groups}
    batches: List[List[Any]] = []
    while len(batches) < max_attempts:
        progressed = False
        for prov, group in groups.items():
            if len(batches) >= max_attempts:
                break
            if offsets[prov] >= len(group):
                continue
            batches.append(group[offsets[prov]:])
            offsets[prov] += step
            progressed = True
        if not progressed:
            break
    return batches


def rotation_exclusions(
    servers: Iterable[Any],
    *,
    visited_providers: Sequence[str] = (),
    visited_relays: Sequence[str] = (),
    bad_servers: Iterable[str] = (),
) -> Tuple[List[str], List[str]]:
    """Wrap rotation history once every healthy provider / relay was visited.

    Returns the ``(providers, relays)`` lists to deprioritize.  When every
    healthy provider has been visited the provider list resets to ``[]``;
    when every healthy relay has been visited the relay list resets to just
    the most recent relay (so it is not picked again) or ``[]`` when there is
    only one relay.
    """
    pool = list(servers)
    bad = set(bad_servers or ())
    healthy = [s for s in pool if _relay_key(s) not in bad] or pool
    providers = [str(p).lower() for p in visited_providers if p]
    relays = [str(r) for r in visited_relays if r]

    healthy_provs = {_provider_of(s) for s in healthy}
    if healthy_provs and healthy_provs <= set(providers):
        providers = []

    healthy_relays = {_relay_key(s) for s in healthy if _relay_key(s)}
    if healthy_relays and healthy_relays <= set(relays):
        relays = [relays[-1]] if len(healthy_relays) > 1 and relays else []
    return providers, relays


def pick_country_probe_targets(
    servers: Iterable[Any],
    *,
    countries: Optional[Sequence[str]] = None,
    first: Sequence[str] = (),
    bad_servers: Iterable[str] = (),
    max_countries: int = 12,
    max_probes: int = 24,
) -> Tuple[List[str], List[Any]]:
    """One healthy relay per ``(country, provider)`` for a quick country sweep.

    ``countries`` limits the sweep (in that order); otherwise ``first`` codes
    lead and the largest countries follow.  Returns ``(codes, servers)``.
    """
    bad = set(bad_servers or ())
    by_country: Dict[str, List[Any]] = {}
    for srv in servers:
        code = str(getattr(srv, "country_code", "") or "").strip().upper()
        if code:
            by_country.setdefault(code, []).append(srv)
    if countries is not None:
        order = [str(c).strip().upper() for c in countries]
    else:
        order = [str(c).strip().upper() for c in first] + sorted(
            by_country, key=lambda c: (-len(by_country[c]), c)
        )
    codes: List[str] = []
    for code in order:
        if code in by_country and code not in codes:
            codes.append(code)
    codes = codes[: max(0, int(max_countries))]

    picks: List[Any] = []
    for code in codes:
        group = by_country[code]
        ordered = [s for s in group if _relay_key(s) not in bad] + [
            s for s in group if _relay_key(s) in bad
        ]
        seen = set()
        for srv in ordered:
            prov = _provider_of(srv)
            if prov in seen:
                continue
            seen.add(prov)
            picks.append(srv)
    return codes, picks[: max(0, int(max_probes))]


def summarize_country_providers(
    servers: Iterable[Any],
    *,
    probes: Optional[Dict[ProbeKey, ProbeResult]] = None,
) -> List[Dict[str, Any]]:
    """Per-provider server count and latency for one country, fastest first."""
    groups: Dict[str, List[Any]] = {}
    for srv in servers:
        if srv is None:
            continue
        groups.setdefault(_provider_of(srv), []).append(srv)

    rows: List[Tuple[Tuple[int, int, int, int, str], Dict[str, Any]]] = []
    for pid, group in groups.items():
        best_tier, best_ms = 9, _UNKNOWN_MS
        measured: Optional[int] = None
        verdicts: List[Optional[bool]] = []
        best_speed: Optional[float] = None
        for srv in group:
            probe = _probe_for(srv, probes)
            tier, ms = effective_latency(srv, probe)
            if (tier, ms) < (best_tier, best_ms):
                best_tier, best_ms = tier, ms
            if probe is not None:
                verdicts.append(probe.reachable)
                if tier == 0 and (measured is None or ms < measured):
                    measured = ms
            speed = _speed_of(srv)
            if speed > 0 and (best_speed is None or speed > best_speed):
                best_speed = speed
        if any(v is True for v in verdicts):
            reachable: Optional[bool] = True
        elif verdicts and all(v is False for v in verdicts):
            reachable = False
        else:
            reachable = None
        cities: List[str] = []
        for srv in group:
            city = str(getattr(srv, "city", "") or "").strip()
            if city and city.casefold() not in {c.casefold() for c in cities}:
                cities.append(city)
        entry = {
            "id": pid,
            "name": _provider_name_of(group[0]),
            "servers": len(group),
            "cities": cities[:6],
            "best_ping_ms": best_ms if best_tier in (0, 1) else None,
            "measured_ping_ms": measured,
            "reachable": reachable,
            "best_speed_mbps": best_speed,
        }
        sort_key = (
            best_tier,
            best_ms,
            _provider_pref(pid, PREFERRED_AUTO_PROVIDERS),
            -len(group),
            pid,
        )
        rows.append((sort_key, entry))
    rows.sort(key=lambda item: item[0])
    return [entry for _key, entry in rows]


def enrich_server_dict(
    server: Any, probes: Optional[Dict[ProbeKey, ProbeResult]] = None
) -> Dict[str, Any]:
    """``server.to_dict()`` plus ``measured_ping_ms`` / ``reachable``.

    A live measurement also replaces ``ping_ms`` so every provider (Riseup
    and CoopVPN report none) shows real latency from this host.
    """
    data = dict(server.to_dict()) if hasattr(server, "to_dict") else {}
    probe = _probe_for(server, probes)
    measured = (
        int(probe.latency_ms)
        if probe is not None and probe.reachable is True and probe.latency_ms
        else None
    )
    data["measured_ping_ms"] = measured
    data["reachable"] = probe.reachable if probe is not None else None
    if measured is not None:
        data["ping_ms"] = measured
    return data
