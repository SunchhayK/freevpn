"""Per-relay reputation: persisted connect outcomes turned into a ranking score.

Every connect attempt, measured RTT, throughput sample and tunnel drop can be
recorded with :func:`record_outcome`.  Outcomes live in a bounded JSON store
(``~/.us-proxy/reputation.json`` by default; the Linux gateway points it at
its ``/data`` volume with :func:`configure`).  :func:`score` folds them into
one 0-100 number:

* **Reliability** (55 %): a Beta-Bernoulli posterior of the connect success
  rate.  The prior is the provider's base rate (:data:`PROVIDER_PRIORS`) worth
  :data:`PRIOR_STRENGTH` pseudo-attempts, so one lucky connect cannot outrank
  a relay with a long clean record.  A drop counts as half a failure.
* **Latency** (30 %): the live probe RTT when given, otherwise the decayed
  mean of recorded RTTs, otherwise the provider-reported ping.
* **Throughput** (10 %) and **time to connect** (5 %), when recorded.

Every event is weighted by ``0.5 ** (age / HALF_LIFE_S)``, so old history
fades back toward the provider prior.  Unknown components score a neutral
0.5.  :func:`lift` (posterior minus prior; ``0.0`` without history) is what
:func:`us_proxy.latency.rank_servers_by_latency` uses as its opt-in
tiebreaker, so relays with no history keep exactly their old order.

Standard library only.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

__all__ = [
    "DEFAULT_PATH",
    "ENV_PATH",
    "ENV_ENABLE",
    "HALF_LIFE_S",
    "PRIOR_STRENGTH",
    "PROVIDER_PRIORS",
    "DEFAULT_PRIOR",
    "OUTCOMES",
    "ReputationStore",
    "relay_key",
    "configure",
    "default_store",
    "enabled_by_env",
    "record_outcome",
    "record_probes",
    "score",
    "explain",
    "lift",
    "reliability",
    "rank",
    "forget",
    "records",
]

DEFAULT_PATH = Path.home() / ".us-proxy" / "reputation.json"
ENV_PATH = "US_PROXY_REPUTATION_FILE"
#: ``1`` makes ``rank_servers_by_latency`` use reputation as a tiebreaker
#: even when the caller does not pass ``reputation=``.
ENV_ENABLE = "US_PROXY_REPUTATION"

SCHEMA_VERSION = 1
HALF_LIFE_S = 3 * 86400.0
MAX_AGE_S = 30 * 86400.0
MAX_RELAYS = 1500
MAX_EVENTS = 40
MAX_SAMPLES = 12

PRIOR_STRENGTH = 2.0
DROP_WEIGHT = 0.5
DEFAULT_PRIOR = 0.5
#: Base connect success rate per provider: the cert-only LEAP providers run
#: their own gateways, VPNGate relays are volunteer machines that churn.
PROVIDER_PRIORS: Dict[str, float] = {
    # The gateway's own internet connection (Home Server exit): no relay to fail.
    "home": 1.0,
    "riseup": 0.8,
    "coopvpn": 0.75,
    "vpnbook": 0.7,
    "vpngate": 0.6,
    "vpngate-mirror": 0.55,
}

WEIGHT_RELIABILITY = 0.55
WEIGHT_LATENCY = 0.30
WEIGHT_THROUGHPUT = 0.10
WEIGHT_CONNECT = 0.05
LATENCY_SCALE_MS = 150.0
CONNECT_SCALE_MS = 8000.0
THROUGHPUT_FULL_MBPS = 50.0

#: Accepted ``outcome`` spellings -> event code (s/f/d) or ``""`` for a
#: measurement-only sample.
OUTCOMES: Dict[str, str] = {
    "success": "s",
    "connected": "s",
    "ok": "s",
    "failure": "f",
    "fail": "f",
    "failed": "f",
    "error": "f",
    "drop": "d",
    "dropped": "d",
    "disconnect": "d",
    "sample": "",
    "probe": "",
    "measurement": "",
}


# ---------------------------------------------------------------------------
# keys
# ---------------------------------------------------------------------------


def _get(obj: Any, *names: str) -> Any:
    for name in names:
        if isinstance(obj, Mapping):
            value = obj.get(name)
        else:
            value = getattr(obj, name, None)
        if value not in (None, ""):
            return value
    return None


def _split_key(text: str) -> Tuple[str, str]:
    """``"riseup:1.2.3.4"`` -> ``("riseup", "1.2.3.4")``; bare relay -> vpngate."""
    raw = str(text or "").strip()
    head, sep, tail = raw.partition(":")
    if sep and head.lower() in PROVIDER_PRIORS and tail:
        relay = tail
        # Full VpnServer ids ("vpngate:1.2.3.4:443:tcp") carry port/proto.
        parts = relay.split(":")
        if len(parts) >= 3 and parts[-1].lower() in ("udp", "tcp") and parts[-2].isdigit():
            relay = ":".join(parts[:-2])
        return head.lower(), relay
    return "vpngate", raw


def relay_key(server: Any, provider: Optional[str] = None) -> str:
    """Stable ``provider:relay`` key for a server object, dict or string.

    The relay part is the IP (or host name) like the gateway's
    ``bad_servers`` list, so one relay keeps one history across ports.
    """
    if isinstance(server, str):
        prov, relay = _split_key(server)
        if provider:
            prov = str(provider).strip().lower()
        return f"{prov}:{relay}"
    relay = str(_get(server, "ip", "hostname") or "").strip()
    prov = str(provider or _get(server, "provider") or "vpngate").strip().lower()
    return f"{prov}:{relay}"


# ---------------------------------------------------------------------------
# store
# ---------------------------------------------------------------------------


def _now(now: Optional[float]) -> float:
    return time.time() if now is None else float(now)


def _decay(age: float) -> float:
    return 0.5 ** (max(0.0, age) / HALF_LIFE_S)


def _num(value: Any) -> Optional[float]:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if num != num or num < 0:  # NaN or negative
        return None
    return num


def _clean_pairs(value: Any, numeric: bool) -> List[List[Any]]:
    """Keep only well-formed ``[ts, value]`` pairs from a persisted list."""
    out: List[List[Any]] = []
    if not isinstance(value, list):
        return out
    for item in value:
        if not isinstance(item, (list, tuple)) or len(item) < 2:
            continue
        ts = _num(item[0])
        if ts is None:
            continue
        if numeric:
            val = _num(item[1])
            if val is None:
                continue
            out.append([ts, val])
        elif str(item[1]) in ("s", "f", "d"):
            out.append([ts, str(item[1])])
    return out


def _clean_record(key: str, rec: Any) -> Optional[Dict[str, Any]]:
    """Normalize one persisted relay record; ``None`` drops it.

    The file is shared with other processes and may be hand-edited, so every
    field is type-checked here once instead of at every read site.
    """
    if not isinstance(rec, dict) or ":" not in key:
        return None
    prov, relay = key.split(":", 1)
    if not relay:
        return None
    clean = dict(rec)
    clean["provider"] = str(rec.get("provider") or prov)
    clean["relay"] = str(rec.get("relay") or relay)
    last_seen = _num(rec.get("last_seen"))
    events = _clean_pairs(rec.get("events"), numeric=False)
    if last_seen is None:
        stamps = [e[0] for e in events]
        last_seen = max(stamps) if stamps else 0.0
    clean["last_seen"] = last_seen
    first_seen = _num(rec.get("first_seen"))
    clean["first_seen"] = first_seen if first_seen is not None else last_seen
    clean["events"] = events
    for field_name in ("connect_ms", "rtt_ms", "throughput_mbps"):
        if field_name in rec:
            clean[field_name] = _clean_pairs(rec.get(field_name), numeric=True)
    totals = rec.get("totals")
    clean["totals"] = {
        name: int(_num(totals.get(name)) or 0)
        for name in ("success", "failure", "drop")
        if isinstance(totals, dict) and _num(totals.get(name)) is not None
    }
    return clean


class ReputationStore:
    """Thread-safe bounded JSON store of per-relay outcomes."""

    def __init__(self, path: Optional[Path | str] = None) -> None:
        self.path = Path(path).expanduser() if path else DEFAULT_PATH
        self._lock = threading.RLock()
        self._data: Optional[Dict[str, Dict[str, Any]]] = None
        self._loaded_mtime: Optional[float] = None

    # -- persistence -------------------------------------------------------

    def _file_mtime(self) -> Optional[float]:
        try:
            return self.path.stat().st_mtime
        except OSError:
            return None

    def _load(self) -> Dict[str, Dict[str, Any]]:
        """Return the relay map, re-reading the file when another process wrote it."""
        mtime = self._file_mtime()
        if self._data is not None and mtime == self._loaded_mtime:
            return self._data
        relays: Dict[str, Dict[str, Any]] = {}
        if mtime is not None:
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raw = None
            if isinstance(raw, dict) and isinstance(raw.get("relays"), dict):
                for k, v in raw["relays"].items():
                    rec = _clean_record(str(k), v)
                    if rec is not None:
                        relays[str(k)] = rec
        self._data = relays
        self._loaded_mtime = mtime
        return relays

    def _save(self, relays: Dict[str, Dict[str, Any]], now: float) -> None:
        self._prune(relays, now)
        payload = {"version": SCHEMA_VERSION, "updated_at": now, "relays": relays}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
            tmp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
            os.replace(str(tmp), str(self.path))
            self._loaded_mtime = self._file_mtime()
        except OSError:
            # History is advisory: a read-only disk must never break a connect.
            pass
        self._data = relays

    @staticmethod
    def _prune(relays: Dict[str, Dict[str, Any]], now: float) -> None:
        for key in [k for k, r in relays.items() if now - float(r.get("last_seen") or 0) > MAX_AGE_S]:
            relays.pop(key, None)
        if len(relays) > MAX_RELAYS:
            ordered = sorted(relays, key=lambda k: float(relays[k].get("last_seen") or 0))
            for key in ordered[: len(relays) - MAX_RELAYS]:
                relays.pop(key, None)

    # -- writes ------------------------------------------------------------

    def record(
        self,
        server: Any,
        outcome: Optional[str] = "sample",
        *,
        connect_ms: Optional[float] = None,
        rtt_ms: Optional[float] = None,
        throughput_mbps: Optional[float] = None,
        error: Optional[str] = None,
        provider: Optional[str] = None,
        country: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        code_key = str(outcome or "sample").strip().lower()
        if code_key not in OUTCOMES:
            raise ValueError(
                f"Unknown outcome {outcome!r}; use one of: success, failure, drop, sample"
            )
        code = OUTCOMES[code_key]
        ts = _now(now)
        key = relay_key(server, provider)
        prov, relay = key.split(":", 1)
        if not relay:
            raise ValueError("Cannot record an outcome for a server without an IP or host name")
        with self._lock:
            relays = dict(self._load())
            rec = dict(relays.get(key) or {})
            rec.setdefault("provider", prov)
            rec.setdefault("relay", relay)
            rec.setdefault("first_seen", ts)
            rec["last_seen"] = ts
            cc = country
            if not cc and not isinstance(server, str):
                cc = _get(server, "country_code", "country_short", "country")
            if cc:
                rec["country"] = str(cc).strip().upper()
            totals = dict(rec.get("totals") or {})
            if code:
                events = list(rec.get("events") or [])
                events.append([ts, code])
                rec["events"] = events[-MAX_EVENTS:]
                name = {"s": "success", "f": "failure", "d": "drop"}[code]
                totals[name] = int(totals.get(name, 0)) + 1
                rec["last_outcome"] = name
                rec[f"last_{name}_at"] = ts
                if code == "f" and error:
                    rec["last_error"] = str(error)[:200]
            rec["totals"] = totals
            for field_name, value in (
                ("connect_ms", connect_ms),
                ("rtt_ms", rtt_ms),
                ("throughput_mbps", throughput_mbps),
            ):
                num = _num(value)
                if num is None:
                    continue
                samples = list(rec.get(field_name) or [])
                samples.append([ts, round(num, 2)])
                rec[field_name] = samples[-MAX_SAMPLES:]
            relays[key] = rec
            self._save(relays, ts)
            return self._summarize(key, rec, ts)

    def forget(
        self,
        keys: Optional[Iterable[Any]] = None,
        *,
        provider: Optional[str] = None,
        now: Optional[float] = None,
    ) -> int:
        """Drop history for ``keys`` / ``provider``; everything when both are omitted."""
        with self._lock:
            relays = dict(self._load())
            before = len(relays)
            if keys is None and provider is None:
                relays = {}
            else:
                wanted = {relay_key(k) for k in (keys or [])}
                bare = {str(k).strip() for k in (keys or []) if isinstance(k, str)}
                prov = str(provider).strip().lower() if provider else None
                relays = {
                    k: r
                    for k, r in relays.items()
                    if not (
                        k in wanted
                        or str(r.get("relay") or "") in bare
                        or (prov is not None and str(r.get("provider") or "") == prov)
                    )
                }
            removed = before - len(relays)
            if removed or keys is None:
                self._save(relays, _now(now))
            return removed

    # -- reads -------------------------------------------------------------

    def get(self, server: Any) -> Optional[Dict[str, Any]]:
        with self._lock:
            rec = self._load().get(relay_key(server))
            return dict(rec) if rec else None

    def has_history(self) -> bool:
        with self._lock:
            return bool(self._load())

    def _evidence(self, rec: Optional[Mapping[str, Any]], now: float) -> Tuple[float, float, float]:
        s = f = d = 0.0
        for item in (rec or {}).get("events") or []:
            try:
                ts, code = float(item[0]), str(item[1])
            except (TypeError, ValueError, IndexError):
                continue
            w = _decay(now - ts)
            if code == "s":
                s += w
            elif code == "f":
                f += w
            elif code == "d":
                d += w
        return s, f, d

    @staticmethod
    def _sample_mean(rec: Optional[Mapping[str, Any]], field_name: str, now: float) -> Optional[float]:
        total = weight = 0.0
        for item in (rec or {}).get(field_name) or []:
            try:
                ts, value = float(item[0]), float(item[1])
            except (TypeError, ValueError, IndexError):
                continue
            w = _decay(now - ts)
            total += w * value
            weight += w
        return total / weight if weight > 0 else None

    def explain(
        self,
        server: Any,
        *,
        rtt_ms: Optional[float] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Score plus every component that went into it."""
        ts = _now(now)
        key = relay_key(server)
        prov = key.split(":", 1)[0]
        with self._lock:
            rec = self._load().get(key)
        prior = PROVIDER_PRIORS.get(prov, DEFAULT_PRIOR)
        s, f, d = self._evidence(rec, ts)
        failures = f + DROP_WEIGHT * d
        evidence = s + failures
        rel = (s + PRIOR_STRENGTH * prior) / (evidence + PRIOR_STRENGTH)

        rtt_source = "none"
        rtt = _num(rtt_ms) if rtt_ms is not None else None
        if rtt:
            rtt_source = "probe"
        else:
            rtt = self._sample_mean(rec, "rtt_ms", ts)
            if rtt:
                rtt_source = "history"
            elif not isinstance(server, str):
                reported = _num(_get(server, "ping_ms", "ping"))
                if reported:
                    rtt, rtt_source = reported, "reported"
        lat = 1.0 / (1.0 + rtt / LATENCY_SCALE_MS) if rtt else 0.5

        conn = self._sample_mean(rec, "connect_ms", ts)
        conn_score = 1.0 / (1.0 + conn / CONNECT_SCALE_MS) if conn else 0.5
        tput = self._sample_mean(rec, "throughput_mbps", ts)
        if tput is None and not isinstance(server, str):
            reported_speed = _num(_get(server, "speed_mbps"))
            tput = reported_speed if reported_speed else None
        tput_score = min(1.0, tput / THROUGHPUT_FULL_MBPS) if tput else 0.5

        total = 100.0 * (
            WEIGHT_RELIABILITY * rel
            + WEIGHT_LATENCY * lat
            + WEIGHT_THROUGHPUT * tput_score
            + WEIGHT_CONNECT * conn_score
        )
        totals = dict((rec or {}).get("totals") or {})
        return {
            "key": key,
            "provider": prov,
            "relay": key.split(":", 1)[1],
            "score": round(total, 1),
            "reliability": round(rel, 4),
            "prior": prior,
            "lift": round(rel - prior, 4) if evidence > 0 else 0.0,
            "confidence": round(evidence / (evidence + PRIOR_STRENGTH), 3),
            "rtt_ms": round(rtt, 1) if rtt else None,
            "rtt_source": rtt_source,
            "connect_ms": round(conn, 1) if conn else None,
            "throughput_mbps": round(tput, 2) if tput else None,
            "successes": int(totals.get("success", 0)),
            "failures": int(totals.get("failure", 0)),
            "drops": int(totals.get("drop", 0)),
            "last_outcome": (rec or {}).get("last_outcome"),
            "last_seen": (rec or {}).get("last_seen"),
            "has_history": rec is not None,
        }

    def score(self, server: Any, *, rtt_ms: Optional[float] = None, now: Optional[float] = None) -> float:
        return float(self.explain(server, rtt_ms=rtt_ms, now=now)["score"])

    def reliability(self, server: Any, *, now: Optional[float] = None) -> float:
        return float(self.explain(server, now=now)["reliability"])

    def lift(self, server: Any, *, now: Optional[float] = None) -> float:
        """Posterior minus provider prior; exactly ``0.0`` without history."""
        ts = _now(now)
        key = relay_key(server)
        with self._lock:
            rec = self._load().get(key)
        if not rec:
            return 0.0
        prior = PROVIDER_PRIORS.get(key.split(":", 1)[0], DEFAULT_PRIOR)
        s, f, d = self._evidence(rec, ts)
        evidence = s + f + DROP_WEIGHT * d
        if evidence <= 0:
            return 0.0
        rel = (s + PRIOR_STRENGTH * prior) / (evidence + PRIOR_STRENGTH)
        return round(rel - prior, 4)

    def rank(
        self,
        servers: Iterable[Any],
        *,
        probes: Optional[Mapping[Any, Any]] = None,
        now: Optional[float] = None,
    ) -> List[Any]:
        """Servers by descending score (stable, so ties keep input order)."""
        items = list(servers)
        ts = _now(now)
        scored = [
            (-self.score(srv, rtt_ms=_probe_rtt(srv, probes), now=ts), idx, srv)
            for idx, srv in enumerate(items)
        ]
        scored.sort(key=lambda row: (row[0], row[1]))
        return [row[2] for row in scored]

    def _summarize(self, key: str, rec: Mapping[str, Any], now: float) -> Dict[str, Any]:
        detail = self.explain(key, now=now)
        detail["country"] = rec.get("country")
        detail["last_error"] = rec.get("last_error")
        return detail

    def records(self, *, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Every relay with history, best score first."""
        ts = _now(now)
        with self._lock:
            relays = dict(self._load())
        rows = [self._summarize(k, r, ts) for k, r in relays.items()]
        rows.sort(key=lambda r: (-r["score"], r["key"]))
        return rows


def _probe_rtt(server: Any, probes: Optional[Mapping[Any, Any]]) -> Optional[float]:
    if not probes:
        return None
    from . import latency  # local import: latency imports this module lazily too

    if isinstance(server, str):
        return None
    if isinstance(server, Mapping):
        host = str(_get(server, "ip", "hostname") or "")
        if not host:
            return None
        probe_key = latency._cache_key(host, server.get("port") or 1194, server.get("proto") or "udp")
    else:
        probe_key = latency.server_probe_key(server)
    probe = probes.get(probe_key)
    if probe is not None and getattr(probe, "reachable", None) is True:
        return _num(getattr(probe, "latency_ms", None))
    return None


# ---------------------------------------------------------------------------
# module-level default store
# ---------------------------------------------------------------------------

_DEFAULT_LOCK = threading.Lock()
_DEFAULT: Optional[ReputationStore] = None


def configure(path: Optional[Path | str] = None) -> ReputationStore:
    """Point the default store at ``path`` (or the env/default path) and return it."""
    global _DEFAULT
    with _DEFAULT_LOCK:
        target = path or os.environ.get(ENV_PATH) or DEFAULT_PATH
        _DEFAULT = ReputationStore(target)
        return _DEFAULT


def default_store() -> ReputationStore:
    global _DEFAULT
    with _DEFAULT_LOCK:
        if _DEFAULT is None:
            _DEFAULT = ReputationStore(os.environ.get(ENV_PATH) or DEFAULT_PATH)
        return _DEFAULT


def enabled_by_env() -> bool:
    return os.environ.get(ENV_ENABLE, "").strip().lower() in ("1", "true", "on", "yes")


def _store(store: Optional[ReputationStore]) -> ReputationStore:
    return store if store is not None else default_store()


def record_outcome(
    server: Any,
    outcome: Optional[str] = "sample",
    *,
    connect_ms: Optional[float] = None,
    rtt_ms: Optional[float] = None,
    throughput_mbps: Optional[float] = None,
    error: Optional[str] = None,
    provider: Optional[str] = None,
    country: Optional[str] = None,
    now: Optional[float] = None,
    store: Optional[ReputationStore] = None,
) -> Dict[str, Any]:
    """Persist one outcome for ``server`` and return its updated summary.

    ``outcome`` is ``success``, ``failure``, ``drop`` or ``sample``
    (measurements only).  ``server`` may be a ``VpnServer``, a
    ``VpnGateServer``, a dict with ``provider``/``ip``, or a
    ``"provider:ip"`` string.  Never raises on I/O errors.
    """
    return _store(store).record(
        server,
        outcome,
        connect_ms=connect_ms,
        rtt_ms=rtt_ms,
        throughput_mbps=throughput_mbps,
        error=error,
        provider=provider,
        country=country,
        now=now,
    )


def record_probes(
    servers: Iterable[Any],
    probes: Mapping[Any, Any],
    *,
    now: Optional[float] = None,
    store: Optional[ReputationStore] = None,
) -> int:
    """Store each reachable probe RTT as a ``sample``; returns how many."""
    target = _store(store)
    count = 0
    seen = set()
    for srv in servers:
        rtt = _probe_rtt(srv, probes)
        key = relay_key(srv)
        if rtt is None or key in seen:
            continue
        seen.add(key)
        target.record(srv, "sample", rtt_ms=rtt, now=now)
        count += 1
    return count


def score(server: Any, *, rtt_ms: Optional[float] = None, store: Optional[ReputationStore] = None) -> float:
    """0-100 composite score for ``server`` (higher is better)."""
    return _store(store).score(server, rtt_ms=rtt_ms)


def explain(server: Any, *, rtt_ms: Optional[float] = None, store: Optional[ReputationStore] = None) -> Dict[str, Any]:
    return _store(store).explain(server, rtt_ms=rtt_ms)


def reliability(server: Any, *, store: Optional[ReputationStore] = None) -> float:
    return _store(store).reliability(server)


def lift(server: Any, *, store: Optional[ReputationStore] = None) -> float:
    return _store(store).lift(server)


def rank(
    servers: Iterable[Any],
    *,
    probes: Optional[Mapping[Any, Any]] = None,
    store: Optional[ReputationStore] = None,
) -> List[Any]:
    """Servers ordered by :func:`score`, best first."""
    return _store(store).rank(servers, probes=probes)


def forget(
    keys: Optional[Sequence[Any]] = None,
    *,
    provider: Optional[str] = None,
    store: Optional[ReputationStore] = None,
) -> int:
    return _store(store).forget(keys, provider=provider)


def records(*, store: Optional[ReputationStore] = None) -> List[Dict[str, Any]]:
    return _store(store).records()
