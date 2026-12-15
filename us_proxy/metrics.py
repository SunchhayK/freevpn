"""Tiny Prometheus text-exposition registry (format 0.0.4), standard library only.

Supports :class:`Counter`, :class:`Gauge` and :class:`Histogram`, each with
optional labels, all thread-safe::

    registry = Registry()
    rx = Counter("usproxy_rx_bytes_total", "Bytes received.", registry=registry)
    rx.inc(1500)
    peers = Gauge("usproxy_peers_online", "Peers online.", ["transport"], registry=registry)
    peers.labels(transport="wireguard").set(1)
    body = registry.expose()

:func:`gateway_metrics` builds a fresh registry from a gateway's ``status()``
for ``GET /api/metrics``; :data:`REGISTRY` holds process-wide metrics.
"""

from __future__ import annotations

import math
import os
import platform
import re
import sys
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

__all__ = [
    "CONTENT_TYPE",
    "Registry",
    "Counter",
    "Gauge",
    "Histogram",
    "REGISTRY",
    "DEFAULT_BUCKETS",
    "format_value",
    "gateway_metrics",
    "observe_check",
    "process_metrics",
    "snapshot",
]

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
DEFAULT_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

_METRIC_NAME = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")
_LABEL_NAME = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")

LabelKey = Tuple[str, ...]


def _json_number(value: float) -> Any:
    """Plain number for JSON; NaN/Inf (not valid JSON) become strings."""
    value = float(value)
    if math.isnan(value) or math.isinf(value):
        return format_value(value)
    return int(value) if value.is_integer() and abs(value) < 1e15 else value


def format_value(value: float) -> str:
    """Render a sample value the way Prometheus parses it."""
    value = float(value)
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "+Inf" if value > 0 else "-Inf"
    if value.is_integer() and abs(value) < 1e15:
        return str(int(value))
    return repr(value)


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _escape_help(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n")


def _label_text(names: Sequence[str], values: Sequence[str]) -> str:
    if not names:
        return ""
    pairs = ",".join(f'{n}="{_escape_label(v)}"' for n, v in zip(names, values))
    return "{" + pairs + "}"


class Registry:
    """Ordered collection of metrics rendered by :meth:`expose`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._metrics: Dict[str, "_Metric"] = {}

    def register(self, metric: "_Metric") -> "_Metric":
        with self._lock:
            if metric.name in self._metrics:
                raise ValueError(f"duplicate metric {metric.name!r}")
            self._metrics[metric.name] = metric
        return metric

    def get(self, name: str) -> Optional["_Metric"]:
        with self._lock:
            return self._metrics.get(name)

    def metrics(self) -> List["_Metric"]:
        with self._lock:
            return list(self._metrics.values())

    def expose(self) -> str:
        """The whole registry in text exposition format 0.0.4."""
        return "".join(metric.expose() for metric in self.metrics())

    def snapshot(self) -> Dict[str, Any]:
        """JSON-friendly view: ``{name: {"type", "help", "samples": [...]}}``."""
        return {metric.name: metric.snapshot() for metric in self.metrics()}


class _Metric:
    kind = "untyped"

    def __init__(
        self,
        name: str,
        documentation: str,
        labelnames: Iterable[str] = (),
        *,
        registry: Optional[Registry] = None,
    ) -> None:
        if not _METRIC_NAME.match(name):
            raise ValueError(f"invalid metric name {name!r}")
        names = tuple(labelnames)
        for label in names:
            if not _LABEL_NAME.match(label) or label.startswith("__"):
                raise ValueError(f"invalid label name {label!r}")
        if len(set(names)) != len(names):
            raise ValueError(f"duplicate label names in {names!r}")
        self.name = name
        self.documentation = documentation
        self.labelnames = names
        self._lock = threading.Lock()
        self._children: Dict[LabelKey, Any] = {}
        if registry is not None:
            registry.register(self)

    def _key(self, args: Sequence[Any], kwargs: Dict[str, Any]) -> LabelKey:
        if args and kwargs:
            raise ValueError("pass label values positionally or by name, not both")
        if kwargs:
            if set(kwargs) != set(self.labelnames):
                raise ValueError(f"{self.name} expects labels {self.labelnames}, got {tuple(kwargs)}")
            return tuple(str(kwargs[n]) for n in self.labelnames)
        if len(args) != len(self.labelnames):
            raise ValueError(f"{self.name} expects {len(self.labelnames)} label values")
        return tuple(str(a) for a in args)

    def _new_child(self) -> Any:  # pragma: no cover - overridden
        raise NotImplementedError

    def labels(self, *args: Any, **kwargs: Any) -> Any:
        """Child for one label-value combination, created on first use."""
        if not self.labelnames:
            raise ValueError(f"{self.name} has no labels")
        key = self._key(args, kwargs)
        with self._lock:
            child = self._children.get(key)
            if child is None:
                child = self._children[key] = self._new_child()
            return child

    def _default(self) -> Any:
        if self.labelnames:
            raise ValueError(f"{self.name} needs .labels(...) first")
        with self._lock:
            child = self._children.get(())
            if child is None:
                child = self._children[()] = self._new_child()
            return child

    def _children_sorted(self) -> List[Tuple[LabelKey, Any]]:
        with self._lock:
            if not self.labelnames and () not in self._children:
                # A label-less metric reports 0 before its first update.
                self._children[()] = self._new_child()
            return sorted(self._children.items(), key=lambda item: item[0])

    def snapshot(self) -> Dict[str, Any]:
        samples = []
        for key, child in self._children_sorted():
            samples.append({"labels": dict(zip(self.labelnames, key)), "value": _json_number(child.get())})
        return {"type": self.kind, "help": self.documentation, "samples": samples}

    def _samples(self) -> List[Tuple[str, str, float]]:
        out: List[Tuple[str, str, float]] = []
        for key, child in self._children_sorted():
            labels = _label_text(self.labelnames, key)
            out.append((self.name, labels, child.get()))
        return out

    def expose(self) -> str:
        lines = [
            f"# HELP {self.name} {_escape_help(self.documentation)}",
            f"# TYPE {self.name} {self.kind}",
        ]
        for name, labels, value in self._samples():
            lines.append(f"{name}{labels} {format_value(value)}")
        return "\n".join(lines) + "\n"


class _Value:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._value = 0.0

    def get(self) -> float:
        with self._lock:
            return self._value


class _CounterValue(_Value):
    def inc(self, amount: float = 1.0) -> None:
        if not amount >= 0:  # also rejects NaN
            raise ValueError("counters can only increase")
        with self._lock:
            self._value += amount


class _GaugeValue(_Value):
    def set(self, value: float) -> None:
        with self._lock:
            self._value = float(value)

    def inc(self, amount: float = 1.0) -> None:
        with self._lock:
            self._value += amount

    def dec(self, amount: float = 1.0) -> None:
        with self._lock:
            self._value -= amount

    def set_to_current_time(self) -> None:
        self.set(time.time())


class Counter(_Metric):
    """Monotonic counter; ``set_total`` mirrors an external cumulative total."""

    kind = "counter"

    def _new_child(self) -> _CounterValue:
        return _CounterValue()

    def inc(self, amount: float = 1.0) -> None:
        self._default().inc(amount)

    def set_total(self, value: float, *label_values: Any, **labels: Any) -> None:
        """Expose an externally kept total such as interface byte counts."""
        child = self.labels(*label_values, **labels) if self.labelnames else self._default()
        with child._lock:
            child._value = max(0.0, float(value))


class Gauge(_Metric):
    kind = "gauge"

    def _new_child(self) -> _GaugeValue:
        return _GaugeValue()

    def set(self, value: float) -> None:
        self._default().set(value)

    def inc(self, amount: float = 1.0) -> None:
        self._default().inc(amount)

    def dec(self, amount: float = 1.0) -> None:
        self._default().dec(amount)


class _HistogramValue:
    def __init__(self, bounds: Tuple[float, ...]) -> None:
        self._lock = threading.Lock()
        self._bounds = bounds
        self._counts = [0] * len(bounds)
        self._sum = 0.0
        self._count = 0

    def observe(self, value: float) -> None:
        value = float(value)
        with self._lock:
            self._sum += value
            self._count += 1
            for index, bound in enumerate(self._bounds):
                if value <= bound:
                    self._counts[index] += 1
                    break
            else:
                # NaN compares false against every bound; +Inf must still equal _count.
                self._counts[-1] += 1

    def snapshot(self) -> Tuple[List[int], float, int]:
        with self._lock:
            cumulative, running = [], 0
            for count in self._counts:
                running += count
                cumulative.append(running)
            return cumulative, self._sum, self._count


class Histogram(_Metric):
    kind = "histogram"

    def __init__(
        self,
        name: str,
        documentation: str,
        labelnames: Iterable[str] = (),
        *,
        buckets: Sequence[float] = DEFAULT_BUCKETS,
        registry: Optional[Registry] = None,
    ) -> None:
        names = tuple(labelnames)
        if "le" in names:
            raise ValueError("'le' is reserved for histogram buckets")
        bounds = sorted(float(b) for b in buckets)
        if not bounds or bounds[-1] != math.inf:
            bounds.append(math.inf)
        if len(set(bounds)) != len(bounds):
            raise ValueError("duplicate histogram buckets")
        self.buckets = tuple(bounds)
        super().__init__(name, documentation, names, registry=registry)

    def _new_child(self) -> _HistogramValue:
        return _HistogramValue(self.buckets)

    def observe(self, value: float) -> None:
        self._default().observe(value)

    def snapshot(self) -> Dict[str, Any]:
        samples = []
        for key, child in self._children_sorted():
            cumulative, total, count = child.snapshot()
            samples.append(
                {
                    "labels": dict(zip(self.labelnames, key)),
                    "buckets": {format_value(b): c for b, c in zip(self.buckets, cumulative)},
                    "sum": _json_number(total),
                    "count": count,
                }
            )
        return {"type": self.kind, "help": self.documentation, "samples": samples}

    def expose(self) -> str:
        lines = [
            f"# HELP {self.name} {_escape_help(self.documentation)}",
            f"# TYPE {self.name} histogram",
        ]
        for key, child in self._children_sorted():
            cumulative, total, count = child.snapshot()
            for bound, value in zip(self.buckets, cumulative):
                labels = _label_text(self.labelnames + ("le",), key + (format_value(bound),))
                lines.append(f"{self.name}_bucket{labels} {value}")
            labels = _label_text(self.labelnames, key)
            lines.append(f"{self.name}_sum{labels} {format_value(total)}")
            lines.append(f"{self.name}_count{labels} {count}")
        return "\n".join(lines) + "\n"


#: Process-wide metrics (scrape counts, diagnostics durations).
REGISTRY = Registry()
SCRAPES = Counter(
    "usproxy_metrics_scrapes_total", "Times /api/metrics was served.", registry=REGISTRY
)
DIAGNOSTIC_SECONDS = Histogram(
    "usproxy_diagnostics_check_duration_seconds",
    "Duration of each diagnostics or leak-test check.",
    ["check", "status"],
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
    registry=REGISTRY,
)


def observe_check(check_id: str, seconds: float, status: str) -> None:
    """``diagnostics.run_checks`` observer feeding :data:`DIAGNOSTIC_SECONDS`."""
    DIAGNOSTIC_SECONDS.labels(check=check_id, status=status).observe(seconds)


_PROCESS_STARTED = time.time()


def _max_rss_bytes() -> Optional[float]:
    try:
        import resource
    except ImportError:  # Windows
        return None
    try:
        rss = float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    except (OSError, ValueError):
        return None
    # ru_maxrss is bytes on macOS and kilobytes on Linux.
    return rss if sys.platform == "darwin" else rss * 1024.0


def process_metrics(*, now: Optional[float] = None, started: Optional[float] = None) -> Registry:
    """Fresh registry describing this process: version, uptime, CPU and memory."""
    from . import __version__

    now = time.time() if now is None else now
    started = _PROCESS_STARTED if started is None else started
    reg = Registry()
    Gauge(
        "usproxy_build_info",
        "us-proxy build; always 1, details in labels.",
        ["version", "python", "platform"],
        registry=reg,
    ).labels(
        version=str(__version__),
        python=platform.python_version(),
        platform=sys.platform,
    ).set(1)
    Gauge("usproxy_process_start_time_seconds", "Unix time the process started.", registry=reg).set(started)
    Gauge("usproxy_process_uptime_seconds", "Seconds since the process started.", registry=reg).set(
        max(0.0, now - started)
    )
    Gauge("usproxy_process_threads", "Live Python threads.", registry=reg).set(threading.active_count())
    try:
        times = os.times()
        Counter("usproxy_process_cpu_seconds_total", "User plus system CPU time.", registry=reg).set_total(
            times.user + times.system
        )
    except OSError:
        pass
    rss = _max_rss_bytes()
    if rss is not None:
        Gauge("usproxy_process_max_resident_memory_bytes", "Peak resident set size.", registry=reg).set(rss)
    return reg


def snapshot(*registries: Registry) -> Dict[str, Any]:
    """Merge registries into one JSON-friendly dict (first registry wins on a name clash)."""
    merged: Dict[str, Any] = {}
    for reg in registries:
        for name, data in reg.snapshot().items():
            merged.setdefault(name, data)
    return merged


# ---------------------------------------------------------------------------
# gateway snapshot
# ---------------------------------------------------------------------------


def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return float(value)
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return None if math.isnan(number) else number


def _call(obj: Any, method: str, **kwargs: Any) -> Dict[str, Any]:
    fn = getattr(obj, method, None)
    if not callable(fn):
        return {}
    try:
        data = fn(**kwargs)
    except TypeError:
        data = fn()
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def gateway_metrics(gateway: Any, *, now: Optional[float] = None) -> Registry:
    """Snapshot ``gateway.status()``/``wireguard_stats()``/``tunnel_stats()`` as metrics."""
    now = time.time() if now is None else now
    status = _call(gateway, "status", check_egress=False)
    for method, prefix in (("wireguard_stats", "wg_"), ("tunnel_stats", "tunnel_")):
        # Only ask for the detailed stats when status() did not already include them.
        extra = _call(gateway, method) if not any(k.startswith(prefix) for k in status) else {}
        for key, value in extra.items():
            status.setdefault(key, value)

    reg = Registry()

    def gauge(name: str, doc: str, value: Any, labels: Optional[Dict[str, str]] = None) -> None:
        number = _number(value)
        if number is None:
            return
        metric = reg.get(name)
        if not isinstance(metric, Gauge):
            metric = Gauge(name, doc, tuple(labels or {}), registry=reg)
        (metric.labels(**labels) if labels else metric).set(number)

    def counter(name: str, doc: str, value: Any, labels: Optional[Dict[str, str]] = None) -> None:
        number = _number(value)
        if number is None:
            return
        metric = reg.get(name)
        if not isinstance(metric, Counter):
            metric = Counter(name, doc, tuple(labels or {}), registry=reg)
        metric.set_total(number, **(labels or {}))

    gauge("usproxy_gateway_up", "1 while the gateway answers status().", 1 if status else 0)
    running = bool(status.get("running"))
    gauge("usproxy_vpn_connected", "1 while the OpenVPN tunnel is up and verified.", running)
    gauge("usproxy_vpn_connecting", "1 while a connect or rotate is in progress.", status.get("connecting", False))
    gauge("usproxy_vpn_killswitch_enabled", "1 when the kill switch is armed.", status.get("killswitch"))
    if status:
        gauge(
            "usproxy_vpn_info",
            "Active egress; always 1, details in labels.",
            1,
            {
                "country": str(status.get("country") or ""),
                "provider": str(status.get("provider") or ""),
                "server": str(status.get("server") or "") if running else "",
            },
        )
    counter("usproxy_vpn_receive_bytes_total", "Bytes received on tun0.", status.get("bytes_in"))
    counter("usproxy_vpn_transmit_bytes_total", "Bytes sent on tun0.", status.get("bytes_out"))
    for source, key in (("reported", "ping_ms"), ("measured", "measured_ping_ms")):
        ms = _number(status.get(key))
        if ms is not None:
            gauge(
                "usproxy_vpn_latency_seconds",
                "Relay round-trip latency.",
                ms / 1000.0,
                {"source": source},
            )
    speed = _number(status.get("speed_mbps"))
    if speed is not None:
        gauge("usproxy_vpn_speed_bits_per_second", "Last speed test result.", speed * 1_000_000)
    connected_at = _number(status.get("connected_at"))
    if running and connected_at:
        gauge("usproxy_vpn_uptime_seconds", "Seconds since the tunnel connected.", max(0.0, now - connected_at))

    if "wg_ready" in status:
        gauge("usproxy_wireguard_ready", "1 when wg0 is configured.", status.get("wg_ready"))
        counter("usproxy_wireguard_receive_bytes_total", "Bytes received from WireGuard peers.", status.get("wg_rx_bytes"))
        counter("usproxy_wireguard_transmit_bytes_total", "Bytes sent to WireGuard peers.", status.get("wg_tx_bytes"))
        handshake = _number(status.get("wg_last_handshake"))
        if handshake:
            gauge(
                "usproxy_wireguard_last_handshake_timestamp_seconds",
                "Unix time of the latest WireGuard handshake.",
                handshake,
            )
    if "tunnel_ready" in status:
        gauge("usproxy_tunnel_ready", "1 while sing-box (Quick Tunnel) is running.", status.get("tunnel_ready"))
        counter("usproxy_tunnel_connections_total", "Quick Tunnel connections accepted.", status.get("tunnel_total_conns"))
        counter("usproxy_tunnel_receive_bytes_total", "Quick Tunnel bytes received.", status.get("tunnel_rx_bytes"))
        counter("usproxy_tunnel_transmit_bytes_total", "Quick Tunnel bytes sent.", status.get("tunnel_tx_bytes"))
    peers_doc = "Clients currently online, by transport."
    if "wg_peer_connected" in status:
        gauge("usproxy_peers_online", peers_doc, status.get("wg_peer_connected"), {"transport": "wireguard"})
    if "tunnel_active_conns" in status:
        gauge("usproxy_peers_online", peers_doc, status.get("tunnel_active_conns"), {"transport": "tunnel"})
    if "ts_running" in status:
        gauge("usproxy_tailscale_running", "1 while tailscaled is up.", status.get("ts_running"))
    return reg
