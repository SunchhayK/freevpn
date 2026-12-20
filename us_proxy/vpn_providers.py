"""Multi-provider free, ungated, no-account OpenVPN server discovery & config builders.

Providers:
* ``vpngate`` — VPNGate live CSV (``https://www.vpngate.net/api/iphone/``), ``vpn``/``vpn`` auth.
* ``vpngate-mirror`` — VPNGate hourly mirror pool (``servers.json`` + lazy per-server config JSON).
* ``riseup`` — RiseupVPN LEAP v3 public anonymous cert-only OpenVPN API.
* ``coopvpn`` — CoopVPN LEAP v5 public anonymous cert-only OpenVPN API.
* ``vpnbook`` — VPNBook free OpenVPN page (public rotating ``vpnbook`` login).

Standard library only.  All provider fetches run in parallel with
per-provider disk caches under ``~/.us-proxy/cache/`` and fault isolation
returning ``(results, provider_errors)``.  A country lookup across every
provider returns once one provider has answered and the rest had a short
grace window (:data:`DEFAULT_STRAGGLER_GRACE`), so one slow provider never
stalls a connect.  :func:`resolve_configs_parallel` resolves lazy profiles
concurrently.
"""

from __future__ import annotations

import concurrent.futures
import html
import http.client
import ipaddress
import json
import os
import queue
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from . import geo
from . import latency
from . import netio
from . import provider_cache
from . import vpngate

__all__ = [
    "DEFAULT_CACHE_DIR",
    "DEFAULT_TIMEOUT",
    "MIRROR_CACHE_TTL",
    "METADATA_CACHE_TTL",
    "CREDS_CACHE_TTL",
    "RISEUP_EIP_URL",
    "RISEUP_CERT_URL",
    "RISEUP_CA_URL",
    "COOPVPN_SERVICE_URL",
    "COOPVPN_GATEWAYS_URL",
    "COOPVPN_CERT_URL",
    "VPNBOOK_PAGE_URL",
    "VPNBOOK_OVPN_URL",
    "VpnProviderError",
    "VpnServer",
    "VpnProvider",
    "VpnGateProvider",
    "VpnGateMirrorProvider",
    "RiseupProvider",
    "CoopVpnProvider",
    "VpnBookProvider",
    "PROVIDERS",
    "get_provider",
    "list_providers",
    "fetch_all_servers",
    "list_all_countries",
    "DEFAULT_STRAGGLER_GRACE",
    "ResolvedConfig",
    "resolve_configs_parallel",
    "enrich_locations",
    "warm_locations",
    "country_cities",
]

DEFAULT_CACHE_DIR = Path.home() / ".us-proxy" / "cache"
DEFAULT_TIMEOUT = 15.0
USER_AGENT = "us-proxy/1.0 (OpenVPN provider client)"

VPNGATE_CACHE_TTL = 300.0  # 5 minutes
MIRROR_CACHE_TTL = 1800.0  # 30 minutes
METADATA_CACHE_TTL = 1800.0  # 30 minutes
CREDS_CACHE_TTL = 86400.0  # 24 hours

#: Seconds the remaining providers get, once one provider has returned relays,
#: before :func:`fetch_all_servers` returns without them.  The stragglers keep
#: running in the background and refresh their disk caches for the next call.
DEFAULT_STRAGGLER_GRACE = 2.5
#: ``fetch_all_servers`` gives up on providers that have not answered after
#: ``max(timeout * FACTOR, MIN)`` seconds, grace or not.
FETCH_ALL_DEADLINE_FACTOR = 4.0
FETCH_ALL_MIN_DEADLINE = 30.0
#: Default concurrency for :func:`resolve_configs_parallel`.
RESOLVE_MAX_WORKERS = 6

RISEUP_EIP_URL = "https://api.black.riseup.net/3/config/eip-service.json"
RISEUP_CERT_URL = "https://api.black.riseup.net/3/cert"
RISEUP_CA_URL = "https://black.riseup.net/ca.crt"

COOPVPN_SERVICE_URL = "https://beta.coopvpn.net/api/5/service"
COOPVPN_GATEWAYS_URL = "https://beta.coopvpn.net/api/5/gateways"
COOPVPN_CERT_URL = "https://beta.coopvpn.net/api/5/openvpn/cert"

#: Gateway ``location`` keys that ``/api/5/service`` may omit from its
#: ``locations`` map (seen live: ``"New York"``), keyed case-insensitively.
COOPVPN_LOCATION_FALLBACKS: Dict[str, Tuple[str, str]] = {
    "new york": ("US", "New York"),
    "ashburn": ("US", "Ashburn"),
    "miami": ("US", "Miami"),
    "seattle": ("US", "Seattle"),
    "amsterdam": ("NL", "Amsterdam"),
    "nuremberg": ("DE", "Nuremberg"),
    "paris": ("FR", "Paris"),
    "montreal": ("CA", "Montreal"),
    "warsaw": ("PL", "Warsaw"),
}

#: OpenVPN page (no CAPTCHA, unlike the WireGuard page) and its download API.
VPNBOOK_PAGE_URL = "https://www.vpnbook.com/freevpn/openvpn"
VPNBOOK_OVPN_URL = (
    "https://www.vpnbook.com/api/openvpn?hostname={hostname}&protocol={protocol}&ip={ip}"
)
VPNBOOK_USERNAME = "vpnbook"
#: ``(protocol key, port, proto)`` endpoints emitted per server.  TCP 443 is
#: VPNBook's own first recommendation; UDP 25000 is the fast UDP option.
VPNBOOK_PROTOCOLS: Tuple[Tuple[str, int, str], ...] = (
    ("tcp443", 443, "tcp"),
    ("udp25000", 25000, "udp"),
)

Fetcher = Callable[[str, float], str]


class VpnProviderError(RuntimeError):
    """Raised when a provider cannot be resolved, fetched, or parsed."""


def _default_fetch(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = netio.MAX_DOCUMENT_BYTES,
) -> str:
    """GET ``url`` as text, refusing a body larger than ``max_bytes``."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return netio.read_capped(response, max_bytes).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
        raise VpnProviderError(f"Could not fetch {url}: {exc}") from exc


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _extract_pem_block(text: str, kind_pattern: str) -> str:
    """Return the first PEM block matching ``kind_pattern`` ('' if absent)."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    pattern = re.compile(
        rf"-----BEGIN {kind_pattern}-----.*?-----END {kind_pattern}-----",
        re.DOTALL,
    )
    match = pattern.search(normalized)
    return match.group(0).strip() if match else ""


def _extract_inline_tag(text: str, tag: str) -> str:
    """Return the inner content (without wrapper tags) of ``<tag>...</tag>``."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    pattern = re.compile(
        rf"^[ \t]*<{re.escape(tag)}>[ \t]*\n(.*?)^[ \t]*</{re.escape(tag)}>[ \t]*$",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(normalized)
    return match.group(1).strip() if match else ""


def _parse_ovpn_remote(config: str) -> Tuple[int, str]:
    """Extract ``(port, proto)`` from a raw OpenVPN profile."""
    port: Optional[int] = None
    proto = ""
    for raw in config.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        parts = line.split()
        if parts[0] == "remote" and len(parts) >= 2:
            if len(parts) >= 3 and port is None:
                parsed = _to_int(parts[2], 0)
                if parsed > 0:
                    port = parsed
            if len(parts) >= 4 and not proto:
                cand = parts[3].lower()
                if cand.startswith(("tcp", "udp")):
                    proto = "tcp" if cand.startswith("tcp") else "udp"
        elif parts[0] == "proto" and len(parts) >= 2 and not proto:
            cand = parts[1].lower()
            if cand.startswith(("tcp", "udp")):
                proto = "tcp" if cand.startswith("tcp") else "udp"
    return (port or 1194, proto or "udp")


def _read_disk_cache(path: Path, ttl: float) -> Tuple[Optional[str], Optional[str]]:
    """Return ``(fresh_text, stale_text)`` for a disk cache file."""
    try:
        stat = path.stat()
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, None
    if not text.strip():
        return None, None
    age = time.time() - stat.st_mtime
    if age <= ttl:
        return text, text
    return None, text


def _write_disk_cache(path: Path, text: str, mode: Optional[int] = None) -> None:
    """Best-effort atomic cache write (temp file + rename); never raises.

    Writing in place let a concurrent reader (another connect, the gateway
    web app) see a truncated credentials file and treat it as corrupt.
    """
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(
            str(tmp),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            mode if mode is not None else 0o644,
        )
        try:
            os.write(fd, text.encode("utf-8"))
        finally:
            os.close(fd)
        if mode is not None:
            os.chmod(str(tmp), mode)
        os.replace(str(tmp), str(path))
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass


def _read_cached_creds(path: Path) -> Optional[Tuple[str, str, str]]:
    """``(ca, cert, key)`` from a fresh LEAP credentials cache, else ``None``."""
    fresh, _ = _read_disk_cache(path, CREDS_CACHE_TTL)
    if fresh is None:
        return None
    try:
        cached = json.loads(fresh)
    except ValueError:
        return None
    if not isinstance(cached, dict):
        return None
    ca = str(cached.get("ca") or "").strip()
    cert = str(cached.get("cert") or "").strip()
    key = str(cached.get("key") or "").strip()
    if ca and cert and key:
        return ca, cert, key
    return None


def _build_leap_ovpn(
    ip: str,
    port: int,
    proto: str,
    ovpn_cfg: Dict[str, Any],
    ca_pem: str,
    cert_pem: str,
    key_pem: str,
) -> str:
    """Assemble an OpenVPN 2.7.9-compatible profile for LEAP cert-only providers.

    Note: Does NOT emit ``key-direction 1`` because neither Riseup nor CoopVPN
    uses ``<tls-auth>``. Does NOT emit ``auth-user-pass``.
    """
    cipher = str(ovpn_cfg.get("cipher") or "AES-256-GCM").strip()
    data_ciphers = str(ovpn_cfg.get("data-ciphers") or cipher or "AES-256-GCM").strip()
    auth = str(ovpn_cfg.get("auth") or "SHA512").strip()
    tls_cipher = str(
        ovpn_cfg.get("tls-cipher") or "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384"
    ).strip()
    tls_ver = str(ovpn_cfg.get("tls-version-min") or "1.2").strip()

    lines = [
        "client",
        "dev tun",
        f"remote {ip} {int(port)} {proto}",
        "nobind",
        "persist-key",
        "persist-tun",
        "remote-cert-tls server",
        f"data-ciphers {data_ciphers}",
        f"cipher {cipher}",
        f"auth {auth}",
        f"tls-cipher {tls_cipher}",
        f"tls-version-min {tls_ver}",
        "<ca>",
        ca_pem.strip(),
        "</ca>",
        "<cert>",
        cert_pem.strip(),
        "</cert>",
        "<key>",
        key_pem.strip(),
        "</key>",
        "",
    ]
    return "\n".join(lines)


@dataclass
class VpnServer:
    """Unified OpenVPN server model across all providers."""

    id: str
    provider: str
    provider_name: str
    hostname: str
    ip: str
    port: int = 1194
    proto: str = "udp"
    country_code: str = ""
    country_name: str = ""
    city: str = ""
    #: State, province or area inside the country (e.g. ``"Washington"``).
    region: str = ""
    score: int = 0
    ping_ms: int = 0
    speed_mbps: float = 0.0
    sessions: int = 0
    uptime: int = 0
    config_ovpn: str = ""
    username: str = ""
    password: str = ""
    mergeable: bool = True
    _config_resolver: Optional[Callable[[float], str]] = field(
        default=None, repr=False, compare=False
    )

    @property
    def config(self) -> str:
        """Alias compatible with :class:`us_proxy.vpngate.VpnGateServer`."""
        return self.config_ovpn

    def resolve_config(self, timeout: float = DEFAULT_TIMEOUT) -> str:
        """Return ``config_ovpn``, lazily fetching it via the provider if empty."""
        if self.config_ovpn:
            return self.config_ovpn
        if self._config_resolver is not None:
            resolved = self._config_resolver(timeout)
            self.config_ovpn = resolved or ""
            if self.config_ovpn and (self.port == 1194 and self.proto == "udp"):
                parsed_port, parsed_proto = _parse_ovpn_remote(self.config_ovpn)
                if parsed_port:
                    self.port = parsed_port
                if parsed_proto:
                    self.proto = parsed_proto
        return self.config_ovpn

    def is_country(self, country: str = "US") -> bool:
        return self.country_code.upper() == geo.normalize_country(country)

    @property
    def location(self) -> str:
        """``"Seattle, Washington"``: city and area, or ``""`` when unknown."""
        return geo.format_location(self.city, self.region)

    def to_dict(self) -> Dict[str, Any]:
        """Public JSON-serializable summary (excludes secrets/certs)."""
        return {
            "id": self.id,
            "provider": self.provider,
            "provider_name": self.provider_name,
            "hostname": self.hostname,
            "ip": self.ip,
            "port": int(self.port),
            "proto": self.proto,
            "country_code": self.country_code,
            "country_name": self.country_name,
            "city": self.city,
            "region": self.region,
            "location": self.location,
            "score": int(self.score),
            "ping_ms": int(self.ping_ms),
            "speed_mbps": float(self.speed_mbps),
            "sessions": int(self.sessions),
            "uptime": int(self.uptime),
        }


class VpnProvider:
    """Base interface for free OpenVPN providers."""

    id: str = ""
    name: str = ""
    description: str = ""
    requires_auth: bool = False

    def __init__(
        self,
        cache_dir: Optional[Path | str] = None,
        fetcher: Optional[Fetcher] = None,
    ) -> None:
        self.cache_dir = Path(cache_dir).expanduser() if cache_dir else DEFAULT_CACHE_DIR
        self._fetcher = fetcher or _default_fetch
        #: Per-provider breaker: 3 failed fetch rounds open it for 60 s.
        self.circuit = provider_cache.CircuitBreaker(threshold=3, cooldown=60.0)
        #: How the last list fetch was served (cache/network/stale/offline...).
        self.last_fetch: Optional[provider_cache.CachedFetch] = None
        #: Single-flight guard so parallel resolves share one credential fetch.
        self._creds_lock = threading.Lock()
        self._creds_flight: Optional[concurrent.futures.Future] = None

    def health(self) -> Dict[str, Any]:
        """Circuit-breaker state and how the last list fetch was served."""
        breaker = getattr(self, "circuit", None)
        last = getattr(self, "last_fetch", None)
        return {
            "id": self.id,
            "circuit": breaker.snapshot() if breaker is not None else None,
            "last_fetch": (
                {
                    "source": last.source,
                    "age_s": round(last.age_s, 1),
                    "url": last.url or None,
                    "error": last.error,
                }
                if last is not None
                else None
            ),
        }

    def fetch_servers(
        self,
        country: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        use_cache: bool = True,
    ) -> List[VpnServer]:
        raise NotImplementedError

    def ensure_config(
        self, server: VpnServer, timeout: float = DEFAULT_TIMEOUT
    ) -> str:
        return server.resolve_config(timeout=timeout)

    def _fetch_text_cached(
        self,
        url: str,
        cache_name: str,
        ttl: float,
        timeout: float,
        use_cache: bool,
        validate: Optional[Callable[[str], None]] = None,
        mode: Optional[int] = None,
        mirrors: Sequence[str] = (),
        max_bytes: int = netio.MAX_DOCUMENT_BYTES,
    ) -> str:
        """Serve ``url`` through :func:`provider_cache.fetch_cached`.

        Fresh copies come from disk, stale ones are served while a background
        refresh runs, and when the provider is down the last good snapshot is
        returned.  ``mirrors`` are tried after ``url`` on every attempt.  The
        built-in fetcher sends ETag / Last-Modified conditional requests and
        refuses a body over ``max_bytes``; an injected ``fetcher`` is called
        plainly as ``fetcher(url, timeout)``.
        """
        urls = [url] + [m for m in mirrors if m and m != url]
        builtin = self._fetcher is _default_fetch
        try:
            result = provider_cache.fetch_cached(
                cache_dir=self.cache_dir,
                name=cache_name,
                urls=urls,
                ttl=ttl,
                timeout=timeout,
                use_cache=use_cache,
                fetcher=None if builtin else self._fetcher,
                validate=validate,
                mode=mode,
                breaker=getattr(self, "circuit", None),
                max_bytes=max_bytes,
            )
        except VpnProviderError:
            raise
        except Exception as exc:
            raise VpnProviderError(str(exc)) from exc
        self.last_fetch = result
        return result.text

    def _fetch_limited(self, url: str, timeout: float, max_bytes: int) -> str:
        """One uncached GET; the built-in fetcher is capped at ``max_bytes``."""
        if self._fetcher is _default_fetch:
            return _default_fetch(url, timeout, max_bytes=max_bytes)
        return self._fetcher(url, timeout)

    def _fetch_many(self, urls: Sequence[str], timeout: float, max_bytes: int) -> List[str]:
        """Uncached GETs of ``urls`` in parallel, results in input order.

        The first failure in input order is raised once every fetch is done.
        """
        if len(urls) <= 1:
            return [self._fetch_limited(u, timeout, max_bytes) for u in urls]
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=len(urls), thread_name_prefix=f"us-proxy-{self.id}-fetch"
        ) as pool:
            futures = [pool.submit(self._fetch_limited, u, timeout, max_bytes) for u in urls]
        return [f.result() for f in futures]

    def _single_flight_creds(
        self, fetch: Callable[[], Tuple[str, str, str]]
    ) -> Tuple[str, str, str]:
        """Run ``fetch`` once for every caller that arrives while it is in flight.

        Resolving several relays of one provider in parallel would otherwise
        mint one client certificate per relay.  Followers get the leader's
        result, or its exception.
        """
        lock = getattr(self, "_creds_lock", None)
        if lock is None:  # a subclass that skipped VpnProvider.__init__
            return fetch()
        with lock:
            running = getattr(self, "_creds_flight", None)
            if running is None:
                flight: concurrent.futures.Future = concurrent.futures.Future()
                self._creds_flight = flight
        if running is not None:
            return running.result()
        try:
            value = fetch()
        except BaseException as exc:
            flight.set_exception(exc)
            raise
        else:
            flight.set_result(value)
            return value
        finally:
            with lock:
                self._creds_flight = None


class VpnGateProvider(VpnProvider):
    """VPNGate live CSV directory (``vpn``/``vpn`` credentials)."""

    id = "vpngate"
    name = "VPNGate"
    description = "Academic public OpenVPN relay list (vpn/vpn, many countries)"
    requires_auth = False

    def fetch_servers(
        self,
        country: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        use_cache: bool = True,
    ) -> List[VpnServer]:
        wanted = (
            geo.normalize_country(country)
            if country is not None and str(country).strip()
            else None
        )

        def _validate_csv(text: str) -> None:
            if "HostName" not in text:
                raise VpnProviderError(
                    "VPNGate returned an unexpected payload (no HostName header)"
                )

        csv_urls = vpngate.csv_urls()
        text = self._fetch_text_cached(
            csv_urls[0],
            "vpngate.csv",
            VPNGATE_CACHE_TTL,
            timeout,
            use_cache,
            validate=_validate_csv,
            mirrors=csv_urls[1:],
            max_bytes=netio.MAX_CSV_BYTES,
        )
        raw_servers = vpngate.sort_servers(
            vpngate.parse_csv(text, country=wanted), by="score"
        )
        results: List[VpnServer] = []
        for s in raw_servers:
            cfg = s.config
            port, proto = _parse_ovpn_remote(cfg) if cfg else (1194, "udp")
            code = s.country_short.strip().upper()
            cname = s.country_long.strip() or (geo.country_name(code) if code else "")
            ident = s.ip or s.hostname
            results.append(
                VpnServer(
                    id=f"vpngate:{ident}:{port}:{proto}",
                    provider=self.id,
                    provider_name=self.name,
                    hostname=s.hostname,
                    ip=s.ip,
                    port=port,
                    proto=proto,
                    country_code=code,
                    country_name=cname,
                    city="",
                    score=s.score,
                    ping_ms=s.ping,
                    speed_mbps=s.speed_mbps,
                    sessions=s.num_vpn_sessions,
                    uptime=s.uptime,
                    config_ovpn=cfg,
                    username=vpngate.VPNGATE_USERNAME,
                    password=vpngate.VPNGATE_PASSWORD,
                    mergeable=True,
                )
            )
        return results


class VpnGateMirrorProvider(VpnProvider):
    """VPNGate hourly mirror pool with lazy per-server config fetching."""

    id = "vpngate-mirror"
    name = "VPNGate Mirror"
    description = "GitHub hourly mirror of VPNGate relays with TCP reachability probes"
    requires_auth = False

    def fetch_servers(
        self,
        country: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        use_cache: bool = True,
    ) -> List[VpnServer]:
        wanted = (
            geo.normalize_country(country)
            if country is not None and str(country).strip()
            else None
        )

        def _validate_pool(text: str) -> None:
            data = json.loads(text)
            if not isinstance(data, dict) or not isinstance(data.get("servers"), list):
                raise VpnProviderError("VPNGate Mirror returned invalid servers.json")

        raw_text = self._fetch_text_cached(
            vpngate.VPNGATE_MIRROR_POOL_URL,
            "vpngate_mirror.json",
            MIRROR_CACHE_TTL,
            timeout,
            use_cache,
            validate=_validate_pool,
        )
        data = json.loads(raw_text)
        rows = data.get("servers") or []

        matching: List[Dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            code = str(row.get("country_code") or "").strip().upper()
            if not code:
                continue
            if wanted and code != wanted:
                continue
            tcp_probe = row.get("tcp_probe")
            reachable = (
                isinstance(tcp_probe, dict)
                and (tcp_probe.get("status") or "") == "reachable"
            )
            if not (bool(row.get("present_in_latest_source")) or reachable):
                continue
            config_meta = row.get("config")
            cfg_path = (
                str(config_meta.get("path") or "").strip()
                if isinstance(config_meta, dict)
                else ""
            )
            if not cfg_path:
                continue
            ip = str(row.get("ip") or "").strip()
            hostname = str(row.get("hostname") or "").strip()
            if not ip and not hostname:
                continue
            matching.append(row)

        matching.sort(
            key=lambda row: (
                0 if row.get("present_in_latest_source") else 1,
                -_to_int(row.get("score"), 0),
                -_to_int(row.get("speed_bps"), 0),
            )
        )

        results: List[VpnServer] = []
        for row in matching:
            code = str(row.get("country_code") or "").strip().upper()
            cname = str(row.get("country_name") or "").strip() or geo.country_name(code)
            hostname = str(row.get("hostname") or "").strip()
            ip = str(row.get("ip") or "").strip()
            cfg_path = str(row["config"]["path"]).strip().lstrip("/")
            port, proto = self._infer_endpoint(row)
            speed_bps = _to_int(row.get("speed_bps"), 0)
            speed_mbps = round(speed_bps / 8_000_000, 2)
            row_id = str(row.get("id") or f"{ip or hostname}:{port}:{proto}").strip()
            server_id = f"vpngate-mirror:{row_id}"

            results.append(
                VpnServer(
                    id=server_id,
                    provider=self.id,
                    provider_name=self.name,
                    hostname=hostname,
                    ip=ip,
                    port=port,
                    proto=proto,
                    country_code=code,
                    country_name=cname,
                    city="",
                    score=_to_int(row.get("score"), 0),
                    ping_ms=_to_int(row.get("ping_ms"), 0),
                    speed_mbps=speed_mbps,
                    sessions=_to_int(row.get("num_vpn_sessions"), 0),
                    uptime=0,
                    config_ovpn="",
                    username=vpngate.VPNGATE_USERNAME,
                    password=vpngate.VPNGATE_PASSWORD,
                    mergeable=True,
                    _config_resolver=self._make_resolver(cfg_path),
                )
            )
        return results

    @staticmethod
    def _infer_endpoint(row: Dict[str, Any]) -> Tuple[int, str]:
        tcp_probe = row.get("tcp_probe")
        if isinstance(tcp_probe, dict):
            ep = tcp_probe.get("connected_endpoint")
            if isinstance(ep, dict):
                port = _to_int(ep.get("port"), 0)
                if port > 0:
                    return port, "tcp"
        targets = row.get("probe_targets")
        if isinstance(targets, list) and targets and isinstance(targets[0], dict):
            port = _to_int(targets[0].get("port"), 0)
            if port > 0:
                return port, "tcp"
        return 1194, "udp"

    def _make_resolver(self, cfg_path: str) -> Callable[[float], str]:
        def resolve(timeout: float = DEFAULT_TIMEOUT) -> str:
            url = vpngate.VPNGATE_MIRROR_CONFIG_URL.format(path=cfg_path)
            raw = self._fetch_limited(url, timeout, netio.MAX_OVPN_BYTES)
            try:
                payload = json.loads(raw)
            except ValueError as exc:
                raise VpnProviderError(
                    f"VPNGate Mirror config {cfg_path} returned invalid JSON: {exc}"
                ) from exc
            if not isinstance(payload, dict):
                raise VpnProviderError(
                    f"VPNGate Mirror config {cfg_path} returned unexpected payload"
                )
            b64 = str(payload.get("openvpn_config_base64") or "").strip()
            decoded = vpngate.decode_config(b64)
            if not decoded.strip():
                raise VpnProviderError(
                    f"VPNGate Mirror config {cfg_path} contained no OpenVPN profile"
                )
            return decoded

        return resolve


class RiseupProvider(VpnProvider):
    """RiseupVPN LEAP v3 anonymous cert-only OpenVPN provider."""

    id = "riseup"
    name = "RiseupVPN"
    description = "Riseup anonymous cert-only OpenVPN (NL, FR, CA, US)"
    requires_auth = False

    _PORT_PREF = {"1194": 0, "443": 1, "80": 2, "53": 3}
    _PROTO_PREF = {"udp": 0, "tcp": 1}

    def fetch_servers(
        self,
        country: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        use_cache: bool = True,
    ) -> List[VpnServer]:
        wanted = (
            geo.normalize_country(country)
            if country is not None and str(country).strip()
            else None
        )

        def _validate_eip(text: str) -> None:
            data = json.loads(text)
            if not isinstance(data, dict) or not isinstance(data.get("gateways"), list):
                raise VpnProviderError("RiseupVPN returned invalid eip-service.json")

        raw_text = self._fetch_text_cached(
            RISEUP_EIP_URL,
            "riseup_service.json",
            METADATA_CACHE_TTL,
            timeout,
            use_cache,
            validate=_validate_eip,
        )
        data = json.loads(raw_text)
        locations = data.get("locations") if isinstance(data.get("locations"), dict) else {}
        ovpn_cfg = (
            data.get("openvpn_configuration")
            if isinstance(data.get("openvpn_configuration"), dict)
            else {}
        )
        gateways = data.get("gateways") or []

        results: List[VpnServer] = []
        for gw in gateways:
            if not isinstance(gw, dict):
                continue
            ip = str(gw.get("ip_address") or "").strip()
            host = str(gw.get("host") or "").strip()
            if not ip and not host:
                continue
            loc_key = str(gw.get("location") or "").strip()
            loc_meta = locations.get(loc_key)
            if not isinstance(loc_meta, dict):
                loc_meta = {}
            code = str(loc_meta.get("country_code") or "").strip().upper()
            if not code:
                continue
            if wanted and code != wanted:
                continue
            city = str(loc_meta.get("name") or loc_key).strip()
            endpoint = self._pick_openvpn_endpoint(gw)
            if endpoint is None:
                continue
            port, proto = endpoint
            cname = geo.country_name(code)
            server_id = f"riseup:{host or ip}:{port}:{proto}"
            results.append(
                VpnServer(
                    id=server_id,
                    provider=self.id,
                    provider_name=self.name,
                    hostname=host,
                    ip=ip or host,
                    port=port,
                    proto=proto,
                    country_code=code,
                    country_name=cname,
                    city=city,
                    score=0,
                    ping_ms=0,
                    speed_mbps=0.0,
                    sessions=0,
                    uptime=0,
                    config_ovpn="",
                    username="",
                    password="",
                    mergeable=True,
                    _config_resolver=self._make_resolver(
                        ip or host, port, proto, ovpn_cfg, use_cache=use_cache
                    ),
                )
            )
        results.sort(key=lambda s: (s.country_code, s.city, s.hostname))
        return results

    def _pick_openvpn_endpoint(self, gw: Dict[str, Any]) -> Optional[Tuple[int, str]]:
        caps = gw.get("capabilities")
        if not isinstance(caps, dict):
            return None
        transports = caps.get("transport")
        if not isinstance(transports, list):
            return None
        candidates: List[Tuple[int, int, int, str]] = []
        for t in transports:
            if not isinstance(t, dict) or t.get("type") != "openvpn":
                continue
            ports = [str(p).strip() for p in (t.get("ports") or []) if str(p).strip()]
            protos = [
                str(p).strip().lower()
                for p in (t.get("protocols") or [])
                if str(p).strip().lower() in ("udp", "tcp")
            ]
            for port_str in ports or ["1194"]:
                port_int = _to_int(port_str, 0)
                if port_int <= 0:
                    continue
                for proto in protos or ["udp"]:
                    candidates.append(
                        (
                            self._PORT_PREF.get(port_str, 10),
                            self._PROTO_PREF.get(proto, 10),
                            port_int,
                            proto,
                        )
                    )
        if not candidates:
            return None
        candidates.sort()
        _, _, best_port, best_proto = candidates[0]
        return best_port, best_proto

    def _load_or_fetch_creds(
        self, timeout: float, use_cache: bool
    ) -> Tuple[str, str, str]:
        creds_path = self.cache_dir / "riseup_creds.json"
        if use_cache:
            cached = _read_cached_creds(creds_path)
            if cached is not None:
                return cached
        return self._single_flight_creds(
            lambda: self._fetch_creds(creds_path, timeout, use_cache)
        )

    def _fetch_creds(
        self, creds_path: Path, timeout: float, use_cache: bool
    ) -> Tuple[str, str, str]:
        if use_cache:
            # A leader that finished just before this flight may have written them.
            cached = _read_cached_creds(creds_path)
            if cached is not None:
                return cached
        # Cert and CA live on different hosts: fetch both at once.
        cert_bundle, ca_bundle = self._fetch_many(
            (RISEUP_CERT_URL, RISEUP_CA_URL), timeout, netio.MAX_OVPN_BYTES
        )
        key_pem = _extract_pem_block(cert_bundle, r"[A-Z0-9 ]*PRIVATE KEY")
        cert_pem = _extract_pem_block(cert_bundle, r"CERTIFICATE")
        ca_pem = _extract_pem_block(ca_bundle, r"CERTIFICATE")
        if not (ca_pem and cert_pem and key_pem):
            raise VpnProviderError("RiseupVPN cert/CA response was incomplete")

        if use_cache:
            payload = json.dumps(
                {"ca": ca_pem, "cert": cert_pem, "key": key_pem, "fetched_at": time.time()},
                indent=2,
            )
            _write_disk_cache(creds_path, payload, mode=0o600)
        return ca_pem, cert_pem, key_pem

    def _make_resolver(
        self,
        ip: str,
        port: int,
        proto: str,
        ovpn_cfg: Dict[str, Any],
        *,
        use_cache: bool,
    ) -> Callable[[float], str]:
        def resolve(timeout: float = DEFAULT_TIMEOUT) -> str:
            ca_pem, cert_pem, key_pem = self._load_or_fetch_creds(timeout, use_cache)
            return _build_leap_ovpn(ip, port, proto, ovpn_cfg, ca_pem, cert_pem, key_pem)

        return resolve


class CoopVpnProvider(VpnProvider):
    """CoopVPN LEAP v5 anonymous cert-only OpenVPN provider."""

    id = "coopvpn"
    name = "CoopVPN"
    description = "CoopVPN anonymous cert-only OpenVPN (US Ashburn/New York, NL, DE, FR, PL)"
    requires_auth = False

    _ENDPOINT_PREF = {
        (1194, "udp"): 0,
        (1194, "tcp"): 1,
        (80, "tcp"): 2,
        (8081, "udp"): 3,
    }

    def fetch_servers(
        self,
        country: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        use_cache: bool = True,
    ) -> List[VpnServer]:
        wanted = (
            geo.normalize_country(country)
            if country is not None and str(country).strip()
            else None
        )

        def _validate_service(text: str) -> None:
            data = json.loads(text)
            if not isinstance(data, dict) or not isinstance(data.get("locations"), dict):
                raise VpnProviderError("CoopVPN returned invalid /api/5/service payload")

        def _validate_gateways(text: str) -> None:
            data = json.loads(text)
            if not isinstance(data, list):
                raise VpnProviderError("CoopVPN returned invalid /api/5/gateways payload")

        # The two documents are independent: fetch them side by side.
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="us-proxy-coopvpn"
        ) as pool:
            svc_future = pool.submit(
                self._fetch_text_cached,
                COOPVPN_SERVICE_URL,
                "coopvpn_service.json",
                METADATA_CACHE_TTL,
                timeout,
                use_cache,
                validate=_validate_service,
            )
            gw_future = pool.submit(
                self._fetch_text_cached,
                COOPVPN_GATEWAYS_URL,
                "coopvpn_gateways.json",
                METADATA_CACHE_TTL,
                timeout,
                use_cache,
                validate=_validate_gateways,
            )
        svc_text = svc_future.result()
        gw_text = gw_future.result()
        svc = json.loads(svc_text)
        gateways = json.loads(gw_text)
        locations = svc.get("locations") if isinstance(svc.get("locations"), dict) else {}
        ovpn_cfg = (
            svc.get("openvpn_configuration")
            if isinstance(svc.get("openvpn_configuration"), dict)
            else {}
        )

        # Deduplicate healthy, non-overloaded OpenVPN gateways per (ip_addr, port, transport).
        deduped: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
        for gw in gateways:
            if not isinstance(gw, dict):
                continue
            if str(gw.get("type") or "").lower() != "openvpn":
                continue
            if not gw.get("healthy", True) or gw.get("overloaded", False):
                continue
            ip = str(gw.get("ip_addr") or gw.get("host") or "").strip()
            port = _to_int(gw.get("port"), 0)
            proto = str(gw.get("transport") or "").strip().lower()
            if not ip or port <= 0 or proto not in ("udp", "tcp"):
                continue
            key = (ip, port, proto)
            existing = deduped.get(key)
            if existing is None or _to_int(gw.get("load"), 0) < _to_int(
                existing.get("load"), 0
            ):
                deduped[key] = gw

        ordered = sorted(
            deduped.items(),
            key=lambda item: (
                _to_int(item[1].get("load"), 0),
                self._ENDPOINT_PREF.get((item[0][1], item[0][2]), 10),
                item[0][0],
            ),
        )

        results: List[VpnServer] = []
        for (ip, port, proto), gw in ordered:
            loc_key = str(gw.get("location") or "").strip()
            code, city = self._resolve_location(loc_key, locations)
            if not code:
                continue
            if wanted and code != wanted:
                continue
            host = str(gw.get("host") or ip).strip()
            cname = geo.country_name(code)
            server_id = f"coopvpn:{ip}:{port}:{proto}"
            results.append(
                VpnServer(
                    id=server_id,
                    provider=self.id,
                    provider_name=self.name,
                    hostname=host,
                    ip=ip,
                    port=port,
                    proto=proto,
                    country_code=code,
                    country_name=cname,
                    city=city,
                    score=0,
                    ping_ms=0,
                    speed_mbps=0.0,
                    sessions=0,
                    uptime=0,
                    config_ovpn="",
                    username="",
                    password="",
                    mergeable=True,
                    _config_resolver=self._make_resolver(
                        ip, port, proto, ovpn_cfg, use_cache=use_cache
                    ),
                )
            )
        return results

    @staticmethod
    def _resolve_location(
        loc_key: str, locations: Dict[str, Any]
    ) -> Tuple[str, str]:
        """Map a gateway ``location`` to ``(country_code, city)``; ``("", "")`` if unknown.

        ``/api/5/gateways`` can list healthy gateways whose location is absent
        from ``/api/5/service`` (live example: ``"New York"``), so after the
        exact and case-insensitive lookups fall back to known LEAP city names
        and finally to the key itself read as a country.
        """
        if not loc_key:
            return "", ""
        folded = " ".join(loc_key.replace("_", " ").replace("-", " ").split()).lower()
        candidates: List[Dict[str, Any]] = []
        exact = locations.get(loc_key)
        if isinstance(exact, dict):
            candidates.append(exact)
        for key, meta in locations.items():
            if not isinstance(meta, dict) or meta is exact:
                continue
            names = (key, meta.get("label"), meta.get("display_name"))
            if any(
                " ".join(str(n or "").replace("_", " ").replace("-", " ").split()).lower()
                == folded
                for n in names
            ):
                candidates.append(meta)
        for meta in candidates:
            code = str(meta.get("country_code") or "").strip().upper()
            if code:
                city = str(meta.get("display_name") or meta.get("label") or loc_key).strip()
                return code, city
        if folded in COOPVPN_LOCATION_FALLBACKS:
            return COOPVPN_LOCATION_FALLBACKS[folded]
        try:
            code = geo.normalize_country(loc_key)
        except ValueError:
            return "", ""
        # Only trust a real country: "ny" would otherwise pass through as "NY".
        if code in geo.SUPPORTED_COUNTRIES:
            return code, ""
        return "", ""

    def _load_or_fetch_creds(
        self, timeout: float, use_cache: bool
    ) -> Tuple[str, str, str]:
        creds_path = self.cache_dir / "coopvpn_creds.json"
        if use_cache:
            cached = _read_cached_creds(creds_path)
            if cached is not None:
                return cached
        return self._single_flight_creds(
            lambda: self._fetch_creds(creds_path, timeout, use_cache)
        )

    def _fetch_creds(
        self, creds_path: Path, timeout: float, use_cache: bool
    ) -> Tuple[str, str, str]:
        if use_cache:
            cached = _read_cached_creds(creds_path)
            if cached is not None:
                return cached
        # One endpoint returns key, cert and CA together.
        bundle = self._fetch_limited(COOPVPN_CERT_URL, timeout, netio.MAX_OVPN_BYTES)
        ca_pem = _extract_inline_tag(bundle, "ca") or _extract_pem_block(
            bundle, r"CERTIFICATE"
        )
        cert_pem = _extract_inline_tag(bundle, "cert")
        key_pem = _extract_inline_tag(bundle, "key") or _extract_pem_block(
            bundle, r"[A-Z0-9 ]*PRIVATE KEY"
        )
        if not (ca_pem and cert_pem and key_pem):
            raise VpnProviderError("CoopVPN /api/5/openvpn/cert response was incomplete")

        if use_cache:
            payload = json.dumps(
                {"ca": ca_pem, "cert": cert_pem, "key": key_pem, "fetched_at": time.time()},
                indent=2,
            )
            _write_disk_cache(creds_path, payload, mode=0o600)
        return ca_pem, cert_pem, key_pem

    def _make_resolver(
        self,
        ip: str,
        port: int,
        proto: str,
        ovpn_cfg: Dict[str, Any],
        *,
        use_cache: bool,
    ) -> Callable[[float], str]:
        def resolve(timeout: float = DEFAULT_TIMEOUT) -> str:
            ca_pem, cert_pem, key_pem = self._load_or_fetch_creds(timeout, use_cache)
            return _build_leap_ovpn(ip, port, proto, ovpn_cfg, ca_pem, cert_pem, key_pem)

        return resolve


_VPNBOOK_HOST_RE = re.compile(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.vpnbook\.com$")
_VPNBOOK_RSC_CHUNK_RE = re.compile(
    r'self\.__next_f\.push\(\[\s*1\s*,\s*"((?:[^"\\]|\\.)*)"\s*\]\)', re.DOTALL
)
_VPNBOOK_SERVER_OBJ_RE = re.compile(r'\{[^{}]*"hostname"\s*:\s*"[^"]*"[^{}]*\}')
_VPNBOOK_TABLE_ROW_RE = re.compile(
    r"<th[^>]*>\s*([A-Za-z0-9.-]+\.vpnbook\.com)\s*</th>\s*<td[^>]*>\s*([^<]+?)\s*</td>",
    re.IGNORECASE,
)
_VPNBOOK_ANY_HOST_RE = re.compile(r"\b([a-z]{2,3}\d+\.vpnbook\.com)\b", re.IGNORECASE)
_VPNBOOK_SECRET = r"[^\s<>\"'\\]{3,64}"
_VPNBOOK_HTML_PASSWORD_RE = re.compile(
    rf">\s*Password\s*</label>.{{0,600}}?<code[^>]*>\s*({_VPNBOOK_SECRET})\s*</code>",
    re.IGNORECASE | re.DOTALL,
)
_VPNBOOK_HTML_USERNAME_RE = re.compile(
    rf">\s*Username\s*</label>.{{0,600}}?<code[^>]*>\s*({_VPNBOOK_SECRET})\s*</code>",
    re.IGNORECASE | re.DOTALL,
)
_VPNBOOK_RSC_TEXT_RE = re.compile(rf'"text"\s*:\s*"({_VPNBOOK_SECRET})"\s*\}}')
_VPNBOOK_FAQ_PASSWORD_RE = re.compile(
    r"Username:\s*vpnbook\.?\s+Password:\s*([A-Za-z0-9!@#$%^&*_+=-]{3,64})",
    re.IGNORECASE,
)
_VPNBOOK_DEV_RE = re.compile(r"^([ \t]*dev[ \t]+)tun\d+[ \t]*$", re.MULTILINE)


def _vpnbook_payloads(text: str) -> List[str]:
    """The page plus its Next.js RSC stream decoded from ``__next_f.push`` chunks.

    The RSC payload carries the server list as JSON inside JS string literals,
    so its quotes arrive escaped (``\\"hostname\\"``).  A plain ``\\"`` -> ``"``
    copy is kept as a last resort in case the chunk wrapper changes shape.
    """
    payloads = [text]
    decoded: List[str] = []
    for chunk in _VPNBOOK_RSC_CHUNK_RE.findall(text):
        try:
            decoded.append(json.loads(f'"{chunk}"'))
        except ValueError:
            continue
    if decoded:
        payloads.append("".join(decoded))
    if '\\"' in text:
        payloads.append(text.replace('\\"', '"'))
    return payloads


def _vpnbook_country(value: Any) -> str:
    """ISO code for a VPNBook country code/name, '' when unknown."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        code = geo.normalize_country(raw)
    except ValueError:
        return ""
    return code if code in geo.SUPPORTED_COUNTRIES else ""


def _vpnbook_host_country(hostname: str) -> str:
    """Country from a ``us16.vpnbook.com``-style host prefix ('uk' -> 'GB')."""
    match = re.match(r"^([a-z]+)\d", hostname)
    return _vpnbook_country(match.group(1)) if match else ""


def _vpnbook_ipv4(value: Any) -> str:
    raw = str(value or "").strip()
    try:
        return str(ipaddress.IPv4Address(raw))
    except ValueError:
        return ""


def parse_vpnbook_servers(text: str) -> List[Dict[str, str]]:
    """Servers listed on the VPNBook OpenVPN page, in page order.

    Reads the embedded JSON objects (``hostname``, ``ipAddress``,
    ``countryCode``, ``countryName``, ``name``) first and falls back to the
    rendered server table, then to bare ``xx123.vpnbook.com`` mentions.  Only
    ``*.vpnbook.com`` hosts are accepted.  Each row is a dict with ``hostname``,
    ``ip`` (may be ''), ``country_code``, ``country_name`` and ``name``.
    """
    found: Dict[str, Dict[str, str]] = {}

    def _add(hostname: str, ip: str, code: str, cname: str, name: str) -> None:
        host = hostname.strip().lower()
        if not _VPNBOOK_HOST_RE.match(host):
            return
        code = code or _vpnbook_host_country(host)
        if not code:
            return
        row = found.get(host)
        if row is None:
            found[host] = {
                "hostname": host,
                "ip": ip,
                "country_code": code,
                "country_name": cname or geo.country_name(code),
                "name": name,
            }
        elif ip and not row["ip"]:
            row["ip"] = ip

    for payload in _vpnbook_payloads(text):
        for raw in _VPNBOOK_SERVER_OBJ_RE.findall(payload):
            try:
                obj = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            cname = str(obj.get("countryName") or "").strip()
            _add(
                str(obj.get("hostname") or ""),
                _vpnbook_ipv4(obj.get("ipAddress")),
                _vpnbook_country(obj.get("countryCode")) or _vpnbook_country(cname),
                cname,
                str(obj.get("name") or "").strip(),
            )
        if found:
            return list(found.values())

    for host, location in _VPNBOOK_TABLE_ROW_RE.findall(text):
        location = html.unescape(location).strip()
        _add(host, "", _vpnbook_country(location), location, "")
    if not found:
        for host in _VPNBOOK_ANY_HOST_RE.findall(text):
            _add(host, "", "", "", "")
    return list(found.values())


def parse_vpnbook_credentials(text: str) -> Tuple[str, str]:
    """``(username, password)`` from the VPNBook page; password '' if absent.

    Tries the rendered ``Password`` ``<code>`` block, then the RSC copy-button
    ``{"text": ...}`` value closest before ``Last updated``, then the FAQ's
    ``Username: vpnbook. Password: ...`` sentence.
    """
    username = VPNBOOK_USERNAME
    match = _VPNBOOK_HTML_USERNAME_RE.search(text)
    if match:
        username = html.unescape(match.group(1)).strip() or VPNBOOK_USERNAME

    match = _VPNBOOK_HTML_PASSWORD_RE.search(text)
    if match:
        password = html.unescape(match.group(1)).strip()
        if password and password != username:
            return username, password

    for payload in _vpnbook_payloads(text)[1:]:
        cut = payload.find("Last updated")
        if cut < 0:
            continue
        window = payload[max(0, cut - 2000):cut]
        values = [v for v in _VPNBOOK_RSC_TEXT_RE.findall(window) if v != username]
        if values:
            return username, values[-1]

    for payload in _vpnbook_payloads(text):
        match = _VPNBOOK_FAQ_PASSWORD_RE.search(payload)
        if match:
            return username, match.group(1)
    return username, ""


def normalize_vpnbook_ovpn(config: str) -> str:
    """Normalize a downloaded profile: ``dev tun1``/``dev tun2`` -> ``dev tun``.

    VPNBook pins numbered tun devices, which macOS utun and the Linux gateway
    (which names its own device) both reject or ignore.
    """
    normalized = config.replace("\r\n", "\n").replace("\r", "\n")
    return _VPNBOOK_DEV_RE.sub(r"\1tun", normalized)


class VpnBookProvider(VpnProvider):
    """VPNBook free OpenVPN servers with the public rotating ``vpnbook`` login."""

    id = "vpnbook"
    name = "VPNBook"
    description = "VPNBook free OpenVPN (public rotating login; US, CA, GB, DE, FR)"
    requires_auth = False

    def fetch_servers(
        self,
        country: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        use_cache: bool = True,
    ) -> List[VpnServer]:
        wanted = (
            geo.normalize_country(country)
            if country is not None and str(country).strip()
            else None
        )

        def _validate_page(text: str) -> None:
            if not parse_vpnbook_servers(text):
                raise VpnProviderError("VPNBook page listed no OpenVPN servers")
            if not parse_vpnbook_credentials(text)[1]:
                raise VpnProviderError("VPNBook page did not show the current password")

        page = self._fetch_text_cached(
            VPNBOOK_PAGE_URL,
            "vpnbook_page.html",
            METADATA_CACHE_TTL,
            timeout,
            use_cache,
            validate=_validate_page,
        )
        rows = parse_vpnbook_servers(page)
        username, password = parse_vpnbook_credentials(page)
        if not rows:
            raise VpnProviderError("VPNBook page listed no OpenVPN servers")
        if not password:
            raise VpnProviderError("VPNBook page did not show the current password")

        results: List[VpnServer] = []
        for row in rows:
            code = row["country_code"]
            if wanted and code != wanted:
                continue
            host = row["hostname"]
            ip = row["ip"]
            for proto_key, port, proto in VPNBOOK_PROTOCOLS:
                results.append(
                    VpnServer(
                        id=f"vpnbook:{host}:{port}:{proto}",
                        provider=self.id,
                        provider_name=self.name,
                        hostname=host,
                        ip=ip or host,
                        port=port,
                        proto=proto,
                        country_code=code,
                        country_name=row["country_name"] or geo.country_name(code),
                        city="",
                        score=0,
                        ping_ms=0,
                        speed_mbps=0.0,
                        sessions=0,
                        uptime=0,
                        config_ovpn="",
                        username=username,
                        password=password,
                        mergeable=True,
                        _config_resolver=self._make_resolver(
                            host, proto_key, ip, use_cache=use_cache
                        ),
                    )
                )
        return results

    @staticmethod
    def ovpn_url(hostname: str, proto_key: str, ip: str = "") -> str:
        url = VPNBOOK_OVPN_URL.format(
            hostname=urllib.parse.quote(hostname, safe=".-"),
            protocol=urllib.parse.quote(proto_key, safe=""),
            ip=urllib.parse.quote(ip, safe="."),
        )
        # Without ``ip`` the API writes the hostname into ``remote``.
        return url if ip else url[: -len("&ip=")]

    def _make_resolver(
        self, hostname: str, proto_key: str, ip: str, *, use_cache: bool
    ) -> Callable[[float], str]:
        url = self.ovpn_url(hostname, proto_key, ip)
        label = f"{hostname} {proto_key}"

        def _validate(text: str) -> None:
            if "<ca>" not in text or not re.search(r"(?m)^\s*remote\s", text):
                raise VpnProviderError(f"VPNBook {label} returned no OpenVPN profile")

        def resolve(timeout: float = DEFAULT_TIMEOUT) -> str:
            builtin = self._fetcher is _default_fetch
            try:
                # Kept off the provider breaker and ``last_fetch``: one missing
                # profile must not mark the server list as failing.
                result = provider_cache.fetch_cached(
                    cache_dir=self.cache_dir,
                    name=f"vpnbook_{hostname}_{proto_key}.ovpn",
                    urls=[url],
                    ttl=METADATA_CACHE_TTL,
                    timeout=timeout,
                    use_cache=use_cache,
                    fetcher=None if builtin else self._fetcher,
                    validate=_validate,
                    # The profile embeds VPNBook's (shared) client key.
                    mode=0o600,
                    max_bytes=netio.MAX_OVPN_BYTES,
                )
            except VpnProviderError:
                raise
            except Exception as exc:
                raise VpnProviderError(f"VPNBook {label}: {exc}") from exc
            return normalize_vpnbook_ovpn(result.text)

        return resolve


PROVIDERS: Dict[str, VpnProvider] = {
    "vpngate": VpnGateProvider(),
    "vpngate-mirror": VpnGateMirrorProvider(),
    "riseup": RiseupProvider(),
    "coopvpn": CoopVpnProvider(),
    "vpnbook": VpnBookProvider(),
}


def _location_candidates(servers: Sequence[VpnServer]) -> List[VpnServer]:
    """Servers still missing a city or area, the city-less ones first."""
    no_city = [s for s in servers if not s.city and s.ip]
    no_region = [s for s in servers if s.city and not s.region and s.ip]
    return no_city + no_region


def _apply_location(server: VpnServer, loc: "geo.IpLocation") -> bool:
    """Fill ``server``'s blank city/region from ``loc``; ``True`` on change.

    A provider-supplied city wins.  The looked-up area is only added when the
    lookup agrees on the city, so ``Paris`` never gets a Dutch province.
    """
    if loc.country_code and server.country_code and loc.country_code.upper() != server.country_code.upper():
        return False
    changed = False
    if not server.city and loc.city:
        server.city = loc.city
        changed = True
        if not server.region and loc.region:
            server.region = loc.region
    elif server.city and not server.region and loc.region:
        if loc.city and loc.city.casefold() == server.city.casefold():
            server.region = loc.region
            changed = True
    return changed


def enrich_locations(
    servers: Sequence[VpnServer],
    *,
    network: bool = False,
    timeout: float = geo.LOCATION_TIMEOUT,
    max_lookups: int = geo.LOCATION_BATCH_SIZE,
    cache: Optional["geo.IpLocationCache"] = None,
) -> int:
    """Fill blank ``city``/``region`` from the relay location cache.

    VPNGate rows carry no city; Riseup and CoopVPN name the city but not the
    area.  Without ``network`` only the disk cache is read, which is instant.
    With it, at most ``max_lookups`` uncached relays are looked up in one
    batch call, so a listing never waits on hundreds of lookups.  Returns the
    number of servers changed.
    """
    store = cache or geo.LOCATION_CACHE
    todo = _location_candidates(servers)
    if not todo:
        return 0
    ips = [s.ip for s in todo]
    if network and max_lookups > 0:
        wanted = store.missing(ips)[: int(max_lookups)]
        if wanted:
            store.lookup(wanted, network=True, timeout=timeout, max_batches=1)
    found = store.cached(ips)
    changed = 0
    for server in todo:
        loc = found.get(server.ip)
        if loc is not None and _apply_location(server, loc):
            changed += 1
    return changed


def warm_locations(
    servers: Sequence[VpnServer],
    *,
    max_batches: int = 3,
    cache: Optional["geo.IpLocationCache"] = None,
) -> bool:
    """Look up uncached relay locations in the background (long-lived processes)."""
    store = cache or geo.LOCATION_CACHE
    return store.warm_async([s.ip for s in _location_candidates(servers)], max_batches=max_batches)


def country_cities(servers: Sequence[Any], limit: int = 12) -> List[str]:
    """Distinct city names in ``servers``, most relays first, at most ``limit``."""
    counts: Dict[str, int] = {}
    names: Dict[str, str] = {}
    order: Dict[str, int] = {}
    for srv in servers:
        city = str(getattr(srv, "city", "") or "").strip()
        if not city:
            continue
        key = city.casefold()
        counts[key] = counts.get(key, 0) + 1
        names.setdefault(key, city)
        order.setdefault(key, len(order))
    ranked = sorted(counts, key=lambda key: (-counts[key], order[key]))
    return [names[key] for key in ranked[: max(0, int(limit))]]


def get_provider(provider_id: str) -> VpnProvider:
    """Return the registered :class:`VpnProvider` for ``provider_id``."""
    key = (provider_id or "").strip().lower()
    if key in PROVIDERS:
        return PROVIDERS[key]
    known = ", ".join(PROVIDERS.keys())
    raise VpnProviderError(
        f"Unknown VPN provider {provider_id!r}; choose from: {known}"
    )


def _selected_providers(provider: Optional[str]) -> List[VpnProvider]:
    if provider is None or not str(provider).strip() or str(provider).strip().lower() == "all":
        return list(PROVIDERS.values())
    return [get_provider(provider)]


def _interleave_servers(
    buckets: Sequence[List[VpnServer]],
) -> List[VpnServer]:
    """Round-robin interleave non-empty provider server lists so no provider starves under --limit."""
    active = [list(b) for b in buckets if b]
    merged: List[VpnServer] = []
    idx = 0
    while active:
        next_active: List[List[VpnServer]] = []
        for bucket in active:
            if idx < len(bucket):
                merged.append(bucket[idx])
                if idx + 1 < len(bucket):
                    next_active.append(bucket)
        active = next_active
        idx += 1
    return merged


def list_providers(
    timeout: float = DEFAULT_TIMEOUT,
    use_cache: bool = True,
) -> List[Dict[str, Any]]:
    """Query all providers in parallel and report health, server count, and country count."""

    def _probe(prov: VpnProvider) -> Dict[str, Any]:
        try:
            servers = prov.fetch_servers(country=None, timeout=timeout, use_cache=use_cache)
            countries = {s.country_code for s in servers if s.country_code}
            return {
                "id": prov.id,
                "name": prov.name,
                "description": prov.description,
                "requires_auth": prov.requires_auth,
                "available": len(servers) > 0,
                "server_count": len(servers),
                "country_count": len(countries),
                "error": None,
            }
        except Exception as exc:
            return {
                "id": prov.id,
                "name": prov.name,
                "description": prov.description,
                "requires_auth": prov.requires_auth,
                "available": False,
                "server_count": 0,
                "country_count": 0,
                "error": str(exc),
            }

    provs = list(PROVIDERS.values())
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(provs)) as pool:
        return list(pool.map(_probe, provs))


def _straggler_grace(
    grace: Optional[float],
    *,
    providers: int,
    country: Optional[str],
    use_cache: bool,
) -> Optional[float]:
    """Resolve ``fetch_all_servers``' grace window; ``None`` waits for every provider."""
    if providers <= 1:
        return None
    if grace is None:
        # Only the connect path (one country, caches on) skips stragglers by
        # default: a full listing must stay complete.
        return DEFAULT_STRAGGLER_GRACE if (country and use_cache) else None
    value = float(grace)
    if value != value or value == float("inf"):  # NaN or inf: wait for all
        return None
    return max(0.0, value)


def fetch_all_servers(
    country: Optional[str] = None,
    provider: Optional[str] = None,
    limit: Optional[int] = None,
    timeout: float = DEFAULT_TIMEOUT,
    use_cache: bool = True,
    straggler_grace: Optional[float] = None,
) -> Tuple[List[VpnServer], Dict[str, str]]:
    """Fetch servers across one or all providers in parallel with fault isolation.

    Returns ``(servers, provider_errors)``.

    ``straggler_grace`` bounds how long slow providers can hold up the answer:
    once one provider has returned relays, the others get that many more
    seconds and are then left behind.  They keep running on daemon threads
    and refresh their disk caches, so the next call usually has them.  The
    default (``None``) applies :data:`DEFAULT_STRAGGLER_GRACE` when several
    providers are asked for one ``country`` with ``use_cache`` on, and waits
    for every provider otherwise.  ``math.inf`` always waits for all of them,
    up to the hard deadline (``FETCH_ALL_DEADLINE_FACTOR`` times ``timeout``,
    at least ``FETCH_ALL_MIN_DEADLINE``).  A straggler left behind once others
    answered appears in neither result; providers still out at the hard
    deadline with nothing returned are reported in ``provider_errors``.
    """
    wanted = (
        geo.normalize_country(country)
        if country is not None and str(country).strip()
        else None
    )
    provs = _selected_providers(provider)
    buckets: Dict[str, List[VpnServer]] = {}
    errors: Dict[str, str] = {}
    grace = _straggler_grace(
        straggler_grace, providers=len(provs), country=wanted, use_cache=use_cache
    )

    def _run(prov: VpnProvider) -> Tuple[str, List[VpnServer], Optional[str]]:
        try:
            rows = prov.fetch_servers(
                country=wanted, timeout=timeout, use_cache=use_cache
            )
            return prov.id, rows, None
        except Exception as exc:
            return prov.id, [], str(exc)

    def _record(pid: str, rows: List[VpnServer], err: Optional[str]) -> None:
        if err is not None:
            errors[pid] = err
        else:
            buckets[pid] = rows

    if len(provs) == 1:
        _record(*_run(provs[0]))
    else:
        # Daemon threads rather than an executor: a straggler left behind must
        # not hold up the caller, nor interpreter exit in a short-lived CLI.
        done: "queue.Queue[Tuple[str, List[VpnServer], Optional[str]]]" = queue.Queue()

        def _worker(prov: VpnProvider) -> None:
            outcome: Tuple[str, List[VpnServer], Optional[str]] = (
                prov.id, [], "provider fetch did not finish"
            )
            try:
                outcome = _run(prov)
            finally:
                done.put(outcome)

        for prov in provs:
            threading.Thread(
                target=_worker,
                args=(prov,),
                name=f"us-proxy-provider-{prov.id}",
                daemon=True,
            ).start()

        pending = len(provs)
        cutoff: Optional[float] = None
        # However the grace resolves, a provider that never returns (a DNS
        # lookup has no timeout of its own) must not hold up ``vpn list``,
        # ``vpn countries`` or a connect past the app's time budget.
        hard_limit = max(float(timeout) * FETCH_ALL_DEADLINE_FACTOR, FETCH_ALL_MIN_DEADLINE)
        hard_deadline = time.monotonic() + hard_limit
        answered: Set[str] = set()
        while pending:
            limit_at = hard_deadline if cutoff is None else min(cutoff, hard_deadline)
            wait = limit_at - time.monotonic()
            if wait <= 0:
                break
            try:
                pid, rows, err = done.get(timeout=wait)
            except queue.Empty:
                break
            pending -= 1
            answered.add(pid)
            _record(pid, rows, err)
            if cutoff is None and grace is not None and rows:
                cutoff = time.monotonic() + grace
        if pending and cutoff is None:
            # Nobody returned relays and the hard deadline passed: the ones
            # still out count as failed, so "every provider failed" holds.
            for prov in provs:
                if prov.id not in answered and prov.id not in errors:
                    errors[prov.id] = f"provider fetch timed out after {hard_limit:g}s"

    ordered_buckets = [buckets.get(prov.id, []) for prov in provs]
    if len(provs) == 1:
        merged = ordered_buckets[0]
    else:
        merged = _interleave_servers(ordered_buckets)

    if limit is not None and limit > 0:
        merged = merged[:limit]
    # Cached relay cities only: a listing never waits on a lookup here.
    try:
        enrich_locations(merged, network=False)
    except Exception:
        pass
    return merged, errors


@dataclass(frozen=True)
class ResolvedConfig:
    """Outcome of resolving one server's OpenVPN profile."""

    server: Any
    config: str = ""
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return bool(self.config) and self.error is None


def _held_config(server: Any) -> str:
    """A profile already in memory, without triggering a lazy fetch."""
    text = getattr(server, "config_ovpn", None)
    if isinstance(text, str) and text:
        return text
    if not hasattr(server, "resolve_config"):
        cfg = getattr(server, "config", "")
        return cfg if isinstance(cfg, str) else ""
    return ""


def _resolve_one(server: Any, timeout: float) -> ResolvedConfig:
    try:
        if hasattr(server, "resolve_config"):
            text = server.resolve_config(timeout=timeout)
        else:
            text = getattr(server, "config", "")
    except Exception as exc:  # one bad relay must not sink the others
        return ResolvedConfig(server, "", str(exc) or type(exc).__name__)
    text = text if isinstance(text, str) else ""
    if not text.strip():
        return ResolvedConfig(server, "", "empty OpenVPN profile")
    return ResolvedConfig(server, text, None)


def resolve_configs_parallel(
    servers: Sequence[Any],
    *,
    max_workers: int = RESOLVE_MAX_WORKERS,
    timeout: float = DEFAULT_TIMEOUT,
) -> List[ResolvedConfig]:
    """Resolve every server's OpenVPN profile concurrently.

    Lazy providers (the VPNGate mirror fetches one document per relay) cost
    one round trip each, so resolving a multi-remote profile in sequence costs
    N round trips.  Here they overlap.  Profiles already in memory are
    returned without a thread.  The same server object listed twice is
    resolved once.  Each failure is isolated: its entry has an empty
    ``config`` and the ``error`` text.  Results follow the input order.
    """
    items = list(servers)
    results: List[Optional[ResolvedConfig]] = [None] * len(items)
    lazy: Dict[int, List[int]] = {}
    for idx, server in enumerate(items):
        held = _held_config(server)
        if held:
            results[idx] = ResolvedConfig(server, held, None)
        else:
            lazy.setdefault(id(server), []).append(idx)

    if lazy:
        firsts = [positions[0] for positions in lazy.values()]
        workers = max(1, min(int(max_workers or 1), len(firsts)))
        if workers == 1:
            outcomes = {i: _resolve_one(items[i], timeout) for i in firsts}
        else:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=workers, thread_name_prefix="us-proxy-resolve"
            ) as pool:
                futures = {i: pool.submit(_resolve_one, items[i], timeout) for i in firsts}
            outcomes = {i: f.result() for i, f in futures.items()}
        for positions in lazy.values():
            outcome = outcomes[positions[0]]
            for idx in positions:
                results[idx] = outcome

    return [r if r is not None else ResolvedConfig(items[i], "", "not resolved") for i, r in enumerate(results)]


def list_all_countries(
    provider: Optional[str] = None,
    timeout: float = DEFAULT_TIMEOUT,
    use_cache: bool = True,
    probes: Optional[Dict[Tuple[str, int, str], "latency.ProbeResult"]] = None,
    warm_locations_async: bool = False,
) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    """Aggregate available countries across one or all providers in parallel.

    Each row also lists its known ``cities`` (most relays first).  Cities come
    from provider metadata and the relay location cache; with
    ``warm_locations_async`` uncached relays are looked up in the background
    so a later listing names more of them.

    ``probes`` maps ``(ip, port, proto)`` to live latency measurements; when
    omitted the shared :data:`latency.DEFAULT_CACHE` is consulted (no network
    calls).  Each country lists its providers fastest first, with per-provider
    ``provider_details``, the ``best_provider`` and whether ``best_ping_ms``
    came from a live measurement (``latency_measured``).

    Returns ``(countries, provider_errors)``.
    """
    servers, errors = fetch_all_servers(
        country=None,
        provider=provider,
        limit=None,
        timeout=timeout,
        use_cache=use_cache,
    )
    probe_map = latency.DEFAULT_CACHE.snapshot() if probes is None else probes
    if warm_locations_async:
        try:
            warm_locations(servers)
        except Exception:
            pass
    groups: Dict[str, List[VpnServer]] = {}
    for s in servers:
        code = s.country_code.strip().upper()
        if not code:
            continue
        groups.setdefault(code, []).append(s)

    rows: List[Dict[str, Any]] = []
    for code, group in groups.items():
        first = group[0]
        details = latency.summarize_country_providers(group, probes=probe_map)
        measured = [d["measured_ping_ms"] for d in details if d.get("measured_ping_ms")]
        best_ping: Optional[int] = details[0]["best_ping_ms"] if details else None
        speeds = [float(s.speed_mbps) for s in group if s.speed_mbps > 0]
        rows.append(
            {
                "code": code,
                "name": geo.country_name(code) if code in geo.SUPPORTED_COUNTRIES else (first.country_name or code),
                "region": geo.country_region(code),
                "cities": country_cities(group),
                "servers": len(group),
                "providers": [d["id"] for d in details],
                "best_ping_ms": best_ping,
                "best_speed_mbps": max(speeds) if speeds else None,
                "provider_details": details,
                "best_provider": details[0]["id"] if details else None,
                "latency_measured": bool(measured),
            }
        )

    rows.sort(key=lambda r: (-r["servers"], r["code"]))
    return rows, errors
