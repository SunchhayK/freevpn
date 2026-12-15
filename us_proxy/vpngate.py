"""VPNGate CSV client: fetch, filter for US exits, export OpenVPN profiles.

The CSV is fetched over HTTPS first (``www.vpngate.net`` itself, then the
GitHub mirrors).  VPNGate also publishes it over plain HTTP; an on-path
attacker answering that request chooses which relays and certificates the
user tunnels through, so the ``http://`` copy is tried last and only when
``US_PROXY_VPNGATE_ALLOW_HTTP=1`` is set.  The endpoint is occasionally slow
or unavailable, so the last successful download is cached on disk and reused
as a fallback.

Exported and shared profiles pass through :func:`ovpn_sanitize.sanitize_ovpn_config`
and are written owner-only: the CSV is untrusted input and a desktop OpenVPN
importing the file would otherwise run any ``up``/``script-security`` the
provider (or a MITM) slipped in.
"""

from __future__ import annotations

import base64
import binascii
import concurrent.futures
import http.client
import json
import os
import shutil
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import netio
from .geo import country_name, normalize_country
from .ovpn_sanitize import (
    REQUIRED_INLINE_BLOCKS,
    extract_inline_block,
    sanitize_ovpn_config,
)

__all__ = [
    "VPNGATE_CSV_URL",
    "VPNGATE_MIRROR_POOL_URL",
    "VPNGATE_MIRROR_CONFIG_URL",
    "VPNGATE_CSV_HTTPS_URL",
    "VPNGATE_CSV_HTTP_URL",
    "VPNGATE_CSV_MIRRORS",
    "ENV_CSV_URLS",
    "ENV_ALLOW_HTTP",
    "csv_urls",
    "DEFAULT_CACHE_PATH",
    "VpnGateServer",
    "VpnGateError",
    "OpenVpnNotFoundError",
    "parse_csv",
    "sort_servers",
    "fetch_csv",
    "fetch_servers",
    "fetch_mirror_pool_servers",
    "get_us_servers",
    "get_servers",
    "list_available_countries",
    "decode_config",
    "embed_credentials",
    "render_export",
    "write_private",
    "export_ovpn",
    "openvpn_available",
    "openvpn_path",
    "require_openvpn",
    "VPNGATE_USERNAME",
    "VPNGATE_PASSWORD",
]

#: Primary CSV endpoint: www.vpngate.net over TLS.
VPNGATE_CSV_URL = "https://www.vpngate.net/api/iphone/"
#: Same URL under the name older callers used for the TLS copy.
VPNGATE_CSV_HTTPS_URL = VPNGATE_CSV_URL
#: The same CSV over plain HTTP.  Only tried last, and only when
#: :data:`ENV_ALLOW_HTTP` is set: a network that intercepts it picks the relays.
VPNGATE_CSV_HTTP_URL = "http://www.vpngate.net/api/iphone/"
VPNGATE_MIRROR_POOL_URL = "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/pool/servers.json"
VPNGATE_MIRROR_CONFIG_URL = (
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/{path}"
)
#: Community GitHub copies of the same CSV, tried after vpngate.net itself.
VPNGATE_CSV_MIRRORS = (
    "https://raw.githubusercontent.com/AbolDev/vpngate-mirror/main/vpngate.csv",
    "https://raw.githubusercontent.com/hadi3146/vpngate-mirrors/main/servers.csv",
    "https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html",
)
#: Comma-separated extra CSV URLs (e.g. a self-hosted copy), tried first.
ENV_CSV_URLS = "US_PROXY_VPNGATE_CSV_URLS"
#: Set to ``1`` to append the plain-HTTP vpngate.net copy as the last resort.
ENV_ALLOW_HTTP = "US_PROXY_VPNGATE_ALLOW_HTTP"
DEFAULT_CACHE_PATH = Path.home() / ".us-proxy" / "vpngate.csv"
#: Parallel config downloads in :func:`fetch_mirror_pool_servers`.
MIRROR_CONFIG_WORKERS = 8
USER_AGENT = "us-proxy/1.0 (VPNGate CSV client)"

COLUMNS = [
    "HostName",
    "IP",
    "Score",
    "Ping",
    "Speed",
    "CountryLong",
    "CountryShort",
    "NumVpnSessions",
    "Uptime",
    "TotalUsers",
    "TotalTraffic",
    "LogType",
    "Operator",
    "Message",
    "OpenVPN_ConfigData_Base64",
]

Fetcher = Callable[[str, float], str]


class VpnGateError(RuntimeError):
    """Raised when the VPNGate list cannot be fetched or parsed."""


class OpenVpnNotFoundError(RuntimeError):
    """Raised when the ``openvpn`` binary is required but missing."""


def _to_int(value: str, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def decode_config(data: str) -> str:
    """Decode the base64 OpenVPN profile embedded in the CSV row."""
    compact = "".join(data.split())
    if not compact:
        return ""
    compact += "=" * (-len(compact) % 4)
    try:
        raw = base64.b64decode(compact, validate=False)
    except (binascii.Error, ValueError):
        return ""
    return raw.decode("utf-8", "replace")


@dataclass
class VpnGateServer:
    hostname: str
    ip: str
    score: int = 0
    ping: int = 0
    speed: int = 0
    country_long: str = ""
    country_short: str = ""
    num_vpn_sessions: int = 0
    uptime: int = 0
    total_users: int = 0
    total_traffic: int = 0
    log_type: str = ""
    operator: str = ""
    message: str = ""
    config_base64: str = ""

    @property
    def is_us(self) -> bool:
        return self.country_short.upper() == "US"

    def is_country(self, country: str = "US") -> bool:
        """True when this relay's country matches ``country`` (code or alias)."""
        return self.country_short.upper() == normalize_country(country)

    @property
    def speed_mbps(self) -> float:
        return round(self.speed / 8_000_000, 2)

    @cached_property
    def config(self) -> str:
        return decode_config(self.config_base64)

    def export_ovpn(self, path: str | Path, check_binary: bool = False) -> Path:
        return export_ovpn(self, path, check_binary=check_binary)

    def to_dict(self) -> Dict[str, object]:
        return {
            "hostname": self.hostname,
            "ip": self.ip,
            "score": self.score,
            "ping": self.ping,
            "speed": self.speed,
            "speed_mbps": self.speed_mbps,
            "country_long": self.country_long,
            "country_short": self.country_short,
            "num_vpn_sessions": self.num_vpn_sessions,
            "uptime": self.uptime,
            "total_users": self.total_users,
            "total_traffic": self.total_traffic,
            "operator": self.operator,
            "message": self.message,
        }


def _split_row(line: str, header: Sequence[str]) -> Optional[List[str]]:
    parts = line.split(",")
    if len(parts) < len(header):
        return None
    if len(parts) > len(header):
        # An unescaped comma inside a text column shifts the tail; the OpenVPN
        # blob is always the last column, so fold the extras back into Message.
        try:
            message_index = list(header).index("Message")
        except ValueError:
            return parts[: len(header)]
        extra = len(parts) - len(header)
        parts = (
            parts[:message_index]
            + [",".join(parts[message_index : message_index + extra + 1])]
            + parts[message_index + extra + 1 :]
        )
    return parts


def parse_csv(text: str, country: Optional[str] = "US") -> List[VpnGateServer]:
    """Parse the VPNGate CSV payload, keeping only ``country`` rows when given."""
    header: Optional[List[str]] = None
    servers: List[VpnGateServer] = []
    wanted = (
        normalize_country(country)
        if country is not None and str(country).strip()
        else None
    )

    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("\ufeff")
        if not line or line.startswith("*"):
            continue
        if line.startswith("#"):
            if header is None and "HostName" in line:
                header = [column.strip() for column in line.lstrip("#").split(",")]
            continue
        if header is None:
            header = list(COLUMNS)
        parts = _split_row(line, header)
        if parts is None or len(parts) < 2:
            continue

        def value(name: str) -> str:
            try:
                return parts[header.index(name)].strip()
            except (ValueError, IndexError):
                return ""

        country_short = value("CountryShort")
        if wanted and country_short.upper() != wanted:
            continue
        servers.append(
            VpnGateServer(
                hostname=value("HostName"),
                ip=value("IP"),
                score=_to_int(value("Score")),
                ping=_to_int(value("Ping")),
                speed=_to_int(value("Speed")),
                country_long=value("CountryLong"),
                country_short=country_short,
                num_vpn_sessions=_to_int(value("NumVpnSessions")),
                uptime=_to_int(value("Uptime")),
                total_users=_to_int(value("TotalUsers")),
                total_traffic=_to_int(value("TotalTraffic")),
                log_type=value("LogType"),
                operator=value("Operator"),
                message=value("Message"),
                config_base64=parts[-1].strip(),
            )
        )
    return servers


def sort_servers(
    servers: Sequence[VpnGateServer], by: str = "score"
) -> List[VpnGateServer]:
    """Sort by ``score`` or ``speed`` (descending) or ``ping`` (ascending)."""
    key = (by or "score").lower()
    if key == "ping":
        return sorted(
            servers, key=lambda server: (server.ping or 1 << 30, -server.score)
        )
    if key == "speed":
        return sorted(servers, key=lambda server: (-server.speed, -server.score))
    if key != "score":
        raise ValueError(f"Unknown sort field {by!r}; use 'score', 'speed' or 'ping'")
    return sorted(servers, key=lambda server: (-server.score, -server.speed))


def _default_fetch(
    url: str, timeout: float, max_bytes: int = netio.MAX_CSV_BYTES
) -> str:
    """GET ``url`` as text, refusing a body larger than ``max_bytes``."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return netio.read_capped(response, max_bytes).decode("utf-8", "replace")


def _document_fetch(url: str, timeout: float) -> str:
    """:func:`_default_fetch` with the cap for JSON documents (mirror pool)."""
    return _default_fetch(url, timeout, max_bytes=netio.MAX_DOCUMENT_BYTES)


def fetch_mirror_pool_servers(
    country: str,
    timeout: float = 15.0,
    fetcher: Optional[Fetcher] = None,
    limit: int = 8,
) -> List[VpnGateServer]:
    """Fallback source: VPNGate mirror pool rows for ``country``.

    The mirror publishes a JSON index (``servers.json``) plus one JSON document
    per OpenVPN config.  Both are fetched defensively: any network or JSON error
    yields an empty list rather than aborting the caller, so the primary CSV
    stays the source of truth.  Only rows that are still in the latest VPNGate
    source or whose TCP probe reported ``reachable`` are considered: rows still
    present in the latest source rank ahead of historical-only rows, then best
    score and speed first, and rows whose config cannot be retrieved are
    skipped.
    """
    wanted = normalize_country(country)
    fetch = fetcher or _document_fetch

    try:
        data = json.loads(fetch(VPNGATE_MIRROR_POOL_URL, timeout))
    except Exception:
        return []
    rows = data.get("servers") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []

    matching: List[Dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if (row.get("country_code") or "").strip().upper() != wanted:
            continue
        tcp_probe = row.get("tcp_probe")
        reachable = (
            isinstance(tcp_probe, dict)
            and (tcp_probe.get("status") or "") == "reachable"
        )
        if not (bool(row.get("present_in_latest_source")) or reachable):
            continue
        matching.append(row)

    matching.sort(
        key=lambda row: (
            0 if row.get("present_in_latest_source") else 1,
            -_to_int(str(row.get("score") or 0)),
            -_to_int(str(row.get("speed_bps") or 0)),
        )
    )

    picked: List[Tuple[Dict[str, Any], str]] = []
    for row in matching[: max(1, int(limit))]:
        config = row.get("config")
        cfg_path = (
            (config.get("path") or "").strip() if isinstance(config, dict) else ""
        )
        if cfg_path:
            picked.append((row, cfg_path))

    def _config(cfg_path: str) -> Any:
        try:
            return json.loads(
                fetch(
                    VPNGATE_MIRROR_CONFIG_URL.format(path=cfg_path.lstrip("/")),
                    timeout,
                )
            )
        except Exception:
            return None

    # One document per relay: fetch them side by side, keep the ranked order.
    if len(picked) > 1:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(MIRROR_CONFIG_WORKERS, len(picked)),
            thread_name_prefix="us-proxy-mirror-config",
        ) as pool:
            documents = list(pool.map(_config, [path for _row, path in picked]))
    else:
        documents = [_config(path) for _row, path in picked]

    servers: List[VpnGateServer] = []
    for (row, _cfg_path), cfg_data in zip(picked, documents):
        b64 = ""
        if isinstance(cfg_data, dict):
            b64 = (cfg_data.get("openvpn_config_base64") or "").strip()
        if not b64:
            continue
        servers.append(
            VpnGateServer(
                hostname=str(row.get("hostname") or ""),
                ip=str(row.get("ip") or ""),
                score=_to_int(str(row.get("score") or 0)),
                ping=_to_int(str(row.get("ping_ms") or 0)),
                speed=_to_int(str(row.get("speed_bps") or 0)),
                country_long=str(row.get("country_name") or country_name(wanted)),
                country_short=wanted,
                num_vpn_sessions=_to_int(str(row.get("num_vpn_sessions") or 0)),
                config_base64=b64,
            )
        )
    return servers


def fetch_csv(
    timeout: float = 15.0,
    url: str = VPNGATE_CSV_URL,
    fetcher: Optional[Fetcher] = None,
) -> str:
    """Download the raw CSV text, raising :class:`VpnGateError` on failure."""
    fetch = fetcher or _default_fetch
    try:
        text = fetch(url, timeout)
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
        raise VpnGateError(
            f"Could not fetch the VPNGate list from {url}: {exc}"
        ) from exc
    if "HostName" not in text:
        raise VpnGateError(
            "VPNGate returned an unexpected payload (no HostName header)"
        )
    return text


def plain_http_allowed() -> bool:
    """Whether ``$US_PROXY_VPNGATE_ALLOW_HTTP`` opts in to the ``http://`` copy."""
    value = os.environ.get(ENV_ALLOW_HTTP, "").strip().lower()
    return value in ("1", "true", "yes", "on")


def csv_urls(primary: str = VPNGATE_CSV_URL) -> List[str]:
    """CSV URLs in the order to try.

    ``$US_PROXY_VPNGATE_CSV_URLS`` first, then ``primary`` (HTTPS), then the
    GitHub mirrors; the plain-HTTP vpngate.net copy comes last and only when
    :func:`plain_http_allowed`, so a network that answers cleartext requests
    never gets to pick the relay list ahead of a TLS source.
    """
    extra = [
        part.strip()
        for part in os.environ.get(ENV_CSV_URLS, "").split(",")
        if part.strip().lower().startswith(("http://", "https://"))
    ]
    candidates = extra + [primary, *VPNGATE_CSV_MIRRORS]
    if plain_http_allowed():
        candidates.append(VPNGATE_CSV_HTTP_URL)
    ordered: List[str] = []
    for url in candidates:
        if url and url not in ordered:
            ordered.append(url)
    return ordered


def _fetch_csv_any(
    timeout: float, url: str, fetcher: Optional[Fetcher]
) -> str:
    """``fetch_csv`` over the mirror list when the default endpoint is used."""
    if fetcher is not None or url != VPNGATE_CSV_URL:
        return fetch_csv(timeout=timeout, url=url, fetcher=fetcher)
    failure: Optional[VpnGateError] = None
    for candidate in csv_urls(url):
        try:
            return fetch_csv(timeout=timeout, url=candidate, fetcher=None)
        except VpnGateError as exc:
            failure = failure or exc
    raise failure or VpnGateError("No VPNGate CSV URL configured")


def _write_cache_atomic(cache_file: Path, text: str) -> None:
    """Replace ``cache_file`` via temp file + rename; never raises.

    A plain ``write_text`` left a truncated CSV behind when two processes
    refreshed at once or the disk filled mid-write.
    """
    tmp = cache_file.with_name(f".{cache_file.name}.{os.getpid()}.tmp")
    try:
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(text, encoding="utf-8")
        os.replace(str(tmp), str(cache_file))
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass


def _cache_path(path: Optional[str | Path]) -> Path:
    return Path(path).expanduser() if path else DEFAULT_CACHE_PATH


def fetch_servers(
    country: Optional[str] = "US",
    timeout: float = 15.0,
    url: str = VPNGATE_CSV_URL,
    fetcher: Optional[Fetcher] = None,
    cache_path: Optional[str | Path] = None,
    use_cache: bool = True,
    sort_by: str = "score",
) -> List[VpnGateServer]:
    """Fetch and parse servers, falling back to the last cached copy."""
    cache_file = _cache_path(cache_path)
    text: Optional[str] = None
    failure: Optional[VpnGateError] = None
    try:
        text = _fetch_csv_any(timeout, url, fetcher)
    except VpnGateError as exc:
        failure = exc

    if text is not None:
        if use_cache:
            _write_cache_atomic(cache_file, text)
    else:
        if use_cache and cache_file.exists():
            try:
                text = cache_file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = None
        if text is None:
            raise failure or VpnGateError("No VPNGate data available")

    parsed = sort_servers(parse_csv(text, country=country), by=sort_by)
    if (
        len(parsed) < 6
        and country is not None
        and str(country).strip()
        and fetcher is None
        and cache_path is None
    ):
        mirror = fetch_mirror_pool_servers(country, timeout=timeout, limit=8)
        if mirror:
            known = {server.ip for server in parsed}
            extra = [server for server in mirror if server.ip not in known]
            if extra:
                # Keep the live primary CSV rows first: a historical mirror row
                # may score higher, but it must never push a live relay back.
                parsed = parsed + sort_servers(extra, by=sort_by)
    return parsed


def get_us_servers(
    limit: Optional[int] = None,
    timeout: float = 15.0,
    fetcher: Optional[Fetcher] = None,
    cache_path: Optional[str | Path] = None,
    sort_by: str = "score",
) -> List[VpnGateServer]:
    """Convenience wrapper: sorted US exits, optionally capped at ``limit``."""
    servers = fetch_servers(
        country="US",
        timeout=timeout,
        fetcher=fetcher,
        cache_path=cache_path,
        sort_by=sort_by,
    )
    return servers[:limit] if limit else servers


def get_servers(
    country: Optional[str] = "US",
    limit: Optional[int] = None,
    timeout: float = 15.0,
    fetcher: Optional[Fetcher] = None,
    cache_path: Optional[str | Path] = None,
    sort_by: str = "score",
) -> List[VpnGateServer]:
    """Sorted exits for ``country`` (name, alias or code), capped at ``limit``."""
    servers = fetch_servers(
        country=country,
        timeout=timeout,
        fetcher=fetcher,
        cache_path=cache_path,
        sort_by=sort_by,
    )
    return servers[:limit] if limit else servers


def list_available_countries(
    timeout: float = 15.0,
    fetcher: Optional[Fetcher] = None,
    cache_path: Optional[str | Path] = None,
    use_cache: bool = True,
) -> List[Dict[str, Any]]:
    """Countries that currently have VPNGate OpenVPN servers.

    Returns ``[{"code", "name", "servers"}, ...]`` sorted by relay count
    (descending) and then by code.
    """
    servers = fetch_servers(
        country=None,
        timeout=timeout,
        fetcher=fetcher,
        cache_path=cache_path,
        use_cache=use_cache,
    )
    counts: Dict[str, int] = {}
    names: Dict[str, str] = {}
    for server in servers:
        code = server.country_short.strip().upper()
        if not code:
            continue
        counts[code] = counts.get(code, 0) + 1
        if code not in names:
            names[code] = server.country_long.strip() or country_name(code)
    return [
        {"code": code, "name": names[code], "servers": count}
        for code, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]


VPNGATE_USERNAME = "vpn"
VPNGATE_PASSWORD = "vpn"


def render_export(
    config: str,
    with_credentials: bool = False,
    username: str = VPNGATE_USERNAME,
    password: str = VPNGATE_PASSWORD,
) -> str:
    """Profile text safe to hand to another OpenVPN client.

    The provider's text goes through :func:`sanitize_ovpn_config` (which drops
    ``up``/``down``/``script-security``/``plugin`` and every other directive
    that runs code or names a file, together with the runtime-managed
    ``auth-user-pass``) and must still carry the ``<ca>``/``<cert>``/``<key>``
    blocks and a ``remote``, or :class:`VpnGateError` is raised.  With
    ``with_credentials`` the shared VPNGate login is appended afterwards as an
    inline ``<auth-user-pass>`` block, the only runtime directive an exported
    file needs.
    """
    if not (config or "").strip():
        raise VpnGateError("Server has no OpenVPN config")
    cleaned = sanitize_ovpn_config(config)
    for tag in REQUIRED_INLINE_BLOCKS:
        if not extract_inline_block(cleaned, tag):
            raise VpnGateError(f"OpenVPN config has no <{tag}> block")
    if not any(line.split()[:1] == ["remote"] for line in cleaned.splitlines()):
        raise VpnGateError("OpenVPN config names no remote")
    if with_credentials:
        cleaned = embed_credentials(cleaned, username, password)
    return cleaned


def write_private(path: str | Path, text: str) -> Path:
    """Write ``text`` to ``path`` created owner-only (0600), like a key file."""
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(descriptor, text.encode("utf-8"))
    finally:
        os.close(descriptor)
    os.chmod(str(target), 0o600)
    return target


def export_ovpn(
    server: VpnGateServer,
    path: str | Path,
    check_binary: bool = False,
    with_credentials: bool = False,
) -> Path:
    """Write the sanitised OpenVPN profile to ``path`` (mode 0600)."""
    if check_binary:
        require_openvpn()
    config = server.config
    if not config:
        raise VpnGateError(
            f"Server {server.ip or server.hostname} has no OpenVPN config"
        )
    try:
        text = render_export(config, with_credentials=with_credentials)
    except VpnGateError as exc:
        raise VpnGateError(f"Server {server.ip or server.hostname}: {exc}") from exc
    return write_private(path, text)


def embed_credentials(
    config: str,
    username: str = VPNGATE_USERNAME,
    password: str = VPNGATE_PASSWORD,
) -> str:
    """Return ``config`` with an inline ``<auth-user-pass>`` block.

    VPNGate profiles ship ``auth-user-pass`` commented out, and every relay
    accepts the same public ``vpn``/``vpn`` login. Embedding it lets a phone
    (or a Windows client) import the profile and connect with no typing.
    Running this on an already-embedded profile yields the same result.
    """
    kept: List[str] = []
    in_block = False
    for line in config.splitlines():
        stripped = line.strip()
        if in_block:
            if stripped.lower() == "</auth-user-pass>":
                in_block = False
            continue
        if stripped.lower().startswith("<auth-user-pass>"):
            if "</auth-user-pass>" not in stripped.lower():
                in_block = True
            continue
        candidate = stripped[1:].strip() if stripped.startswith("#") else stripped
        if candidate == "auth-user-pass" or candidate.startswith("auth-user-pass "):
            continue
        kept.append(line)

    while kept and not kept[-1].strip():
        kept.pop()
    kept.extend(
        (
            "auth-user-pass",
            "<auth-user-pass>",
            username,
            password,
            "</auth-user-pass>",
        )
    )
    return "\n".join(kept) + "\n"


def openvpn_path() -> Optional[str]:
    """Path to the ``openvpn`` binary, or ``None`` when it is not installed."""
    return shutil.which("openvpn")


def openvpn_available() -> bool:
    return openvpn_path() is not None


def require_openvpn() -> str:
    """Return the ``openvpn`` path or raise a message the user can act on."""
    path = openvpn_path()
    if not path:
        raise OpenVpnNotFoundError(
            "OpenVPN binary not found on PATH. Install it via 'brew install openvpn'."
        )
    return path
