"""Public IP and geolocation lookups, optionally through a proxy.

Standard library only.  ``ip-api.com``'s free tier is HTTP-only, so
``ipinfo.io`` and ``httpbin.org`` are used as fallbacks when it is
unreachable or rate limited.  Lookups are cached for a short while so
repeated calls do not hammer the free endpoints.
"""

from __future__ import annotations

import concurrent.futures
import http.client
import ipaddress
import re
import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

__all__ = [
    "GeoInfo",
    "GeoLookupError",
    "DEFAULT_TIMEOUT",
    "SUPPORTED_COUNTRIES",
    "COUNTRY_ALIASES",
    "COUNTRY_REGIONS",
    "normalize_country",
    "country_name",
    "country_region",
    "list_supported_countries",
    "get_geo",
    "get_public_ip",
    "trace_lookup",
    "is_us_ip",
    "is_country_ip",
    "clear_cache",
    "GeoConsensus",
    "CONSENSUS_SOURCES",
    "get_geo_consensus",
    "parse_asn",
]

DEFAULT_TIMEOUT = 5.0
CACHE_TTL = 60.0
USER_AGENT = "us-proxy/1.0"

IP_API_URL = (
    "http://ip-api.com/json/{query}"
    "?fields=status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,query"
)
IPINFO_URL = "https://ipinfo.io/json"
HTTPBIN_IP_URL = "https://httpbin.org/ip"

#: Cloudflare's plain-text trace endpoint, addressed by IP literal so it needs
#: no name resolution of its own.
TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
TRACE_TIMEOUT = 5.0
TRACE_MAX_BYTES = 4096

#: Selectable egress countries, ordered: ISO alpha-2 code -> display name.
SUPPORTED_COUNTRIES: Dict[str, str] = {
    "US": "United States",
    "SG": "Singapore",
    "JP": "Japan",
    "KR": "South Korea",
    "GB": "United Kingdom",
    "DE": "Germany",
    "NL": "Netherlands",
    "CA": "Canada",
    "AU": "Australia",
    "FR": "France",
    "HK": "Hong Kong",
    "TH": "Thailand",
    "VN": "Vietnam",
    "CH": "Switzerland",
    "SE": "Sweden",
    "IN": "India",
    "BR": "Brazil",
    "RO": "Romania",
    "ID": "Indonesia",
    "PL": "Poland",
    "ES": "Spain",
    "IT": "Italy",
    "MX": "Mexico",
    "MY": "Malaysia",
    "NO": "Norway",
    "HR": "Croatia",
    "HU": "Hungary",
    "CZ": "Czechia",
    "UA": "Ukraine",
    "RU": "Russia",
    "AE": "United Arab Emirates",
    "CL": "Chile",
    "CO": "Colombia",
    "PE": "Peru",
    "IR": "Iran",
    "VE": "Venezuela",
    "GD": "Grenada",
    "TW": "Taiwan",
    "AT": "Austria",
    "BE": "Belgium",
    "DK": "Denmark",
    "FI": "Finland",
    "IE": "Ireland",
    "NZ": "New Zealand",
    "PT": "Portugal",
    "TR": "Turkey",
    "AR": "Argentina",
    "ZA": "South Africa",
    "IL": "Israel",
    "SA": "Saudi Arabia",
    "PH": "Philippines",
    "KH": "Cambodia",
}

#: Geographic region grouping for each country code.
COUNTRY_REGIONS: Dict[str, str] = {
    # Americas
    "US": "Americas",
    "CA": "Americas",
    "BR": "Americas",
    "MX": "Americas",
    "CL": "Americas",
    "CO": "Americas",
    "PE": "Americas",
    "VE": "Americas",
    "GD": "Americas",
    "AR": "Americas",
    # Europe
    "GB": "Europe",
    "DE": "Europe",
    "NL": "Europe",
    "FR": "Europe",
    "CH": "Europe",
    "SE": "Europe",
    "RO": "Europe",
    "PL": "Europe",
    "ES": "Europe",
    "IT": "Europe",
    "NO": "Europe",
    "HR": "Europe",
    "HU": "Europe",
    "CZ": "Europe",
    "UA": "Europe",
    "RU": "Europe",
    "AT": "Europe",
    "BE": "Europe",
    "DK": "Europe",
    "FI": "Europe",
    "IE": "Europe",
    "PT": "Europe",
    # Asia-Pacific
    "SG": "Asia-Pacific",
    "JP": "Asia-Pacific",
    "KR": "Asia-Pacific",
    "AU": "Asia-Pacific",
    "HK": "Asia-Pacific",
    "TH": "Asia-Pacific",
    "VN": "Asia-Pacific",
    "IN": "Asia-Pacific",
    "ID": "Asia-Pacific",
    "MY": "Asia-Pacific",
    "TW": "Asia-Pacific",
    "NZ": "Asia-Pacific",
    "PH": "Asia-Pacific",
    "KH": "Asia-Pacific",
    # Middle East & Africa
    "AE": "Middle East & Africa",
    "IR": "Middle East & Africa",
    "TR": "Middle East & Africa",
    "ZA": "Middle East & Africa",
    "IL": "Middle East & Africa",
    "SA": "Middle East & Africa",
}

#: Lowercase names and common aliases -> ISO alpha-2 code.
COUNTRY_ALIASES: Dict[str, str] = {
    "usa": "US",
    "united states": "US",
    "united states of america": "US",
    "america": "US",
    "singapore": "SG",
    "sgp": "SG",
    "japan": "JP",
    "jpn": "JP",
    "south korea": "KR",
    "korea": "KR",
    "korea republic of": "KR",
    "republic of korea": "KR",
    "kor": "KR",
    "uk": "GB",
    "united kingdom": "GB",
    "great britain": "GB",
    "britain": "GB",
    "england": "GB",
    "gbr": "GB",
    "germany": "DE",
    "deutschland": "DE",
    "deu": "DE",
    "netherlands": "NL",
    "holland": "NL",
    "nld": "NL",
    "canada": "CA",
    "can": "CA",
    "australia": "AU",
    "aus": "AU",
    "france": "FR",
    "fra": "FR",
    "hong kong": "HK",
    "hk": "HK",
    "hkg": "HK",
    "thailand": "TH",
    "tha": "TH",
    "vietnam": "VN",
    "viet nam": "VN",
    "vnm": "VN",
    "switzerland": "CH",
    "che": "CH",
    "sweden": "SE",
    "swe": "SE",
    "india": "IN",
    "ind": "IN",
    "brazil": "BR",
    "bra": "BR",
    "romania": "RO",
    "rou": "RO",
    "indonesia": "ID",
    "idn": "ID",
    "poland": "PL",
    "pol": "PL",
    "spain": "ES",
    "esp": "ES",
    "italy": "IT",
    "ita": "IT",
    "mexico": "MX",
    "mex": "MX",
    "malaysia": "MY",
    "mys": "MY",
    "norway": "NO",
    "nor": "NO",
    "croatia": "HR",
    "hrv": "HR",
    "hrvatska": "HR",
    "hungary": "HU",
    "hun": "HU",
    "czechia": "CZ",
    "czech republic": "CZ",
    "cze": "CZ",
    "ukraine": "UA",
    "ukr": "UA",
    "russia": "RU",
    "russian federation": "RU",
    "rus": "RU",
    "united arab emirates": "AE",
    "uae": "AE",
    "are": "AE",
    "chile": "CL",
    "chl": "CL",
    "colombia": "CO",
    "col": "CO",
    "peru": "PE",
    "per": "PE",
    "iran": "IR",
    "irn": "IR",
    "iran (islamic republic of)": "IR",
    "venezuela": "VE",
    "ven": "VE",
    "grenada": "GD",
    "grd": "GD",
    "taiwan": "TW",
    "twn": "TW",
    "austria": "AT",
    "aut": "AT",
    "belgium": "BE",
    "bel": "BE",
    "denmark": "DK",
    "dnk": "DK",
    "finland": "FI",
    "fin": "FI",
    "ireland": "IE",
    "irl": "IE",
    "new zealand": "NZ",
    "nzl": "NZ",
    "portugal": "PT",
    "prt": "PT",
    "turkey": "TR",
    "turkiye": "TR",
    "tur": "TR",
    "argentina": "AR",
    "arg": "AR",
    "south africa": "ZA",
    "zaf": "ZA",
    "israel": "IL",
    "isr": "IL",
    "saudi arabia": "SA",
    "sau": "SA",
    "philippines": "PH",
    "phl": "PH",
    "cambodia": "KH",
    "khm": "KH",
    "kampuchea": "KH",
    "phnom penh": "KH",
}
# Every full country name is also an alias for its own code.
COUNTRY_ALIASES.update({name.lower(): code for code, name in SUPPORTED_COUNTRIES.items()})


def normalize_country(value: Optional[str]) -> str:
    """Resolve a country name, alias or 2-letter code to an ISO alpha-2 code.

    ``None`` and blank input resolve to ``"US"`` so the unconfigured default is
    unchanged.  Any valid 2-letter code passes through uppercased, even one that
    is not in :data:`SUPPORTED_COUNTRIES`.
    """
    if value is None or not str(value).strip():
        return "US"
    cleaned = str(value).strip().lower()
    if cleaned in COUNTRY_ALIASES:
        return COUNTRY_ALIASES[cleaned]
    if len(cleaned) == 2 and cleaned.isascii() and cleaned.isalpha():
        return cleaned.upper()
    raise ValueError(
        f"Unknown country {value!r}; use a 2-letter code like 'US' or 'SG' "
        "(see './us-proxy countries')."
    )


def country_name(code: Optional[str]) -> str:
    """Display name for a country code, falling back to the code itself."""
    norm = normalize_country(code)
    return SUPPORTED_COUNTRIES.get(norm, norm)


def country_region(code: Optional[str]) -> str:
    """Geographic region for a country code (Americas/Europe/Asia-Pacific/Middle East & Africa/Other)."""
    if code is None or not str(code).strip():
        return "Other"
    try:
        norm = normalize_country(code)
    except ValueError:
        norm = str(code).strip().upper()
    return COUNTRY_REGIONS.get(norm, "Other")


def list_supported_countries() -> List[Dict[str, Any]]:
    """The selectable countries as ``[{"code": ..., "name": ...}, ...]``."""
    return [{"code": code, "name": name} for code, name in SUPPORTED_COUNTRIES.items()]


class GeoLookupError(RuntimeError):
    """Raised when no provider could answer a lookup."""


@dataclass(frozen=True)
class GeoInfo:
    """Normalised result from one of the geolocation providers."""

    ip: str
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    postal_code: str = ""
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    timezone: str = ""
    isp: str = ""
    org: str = ""
    asn: str = ""
    source: str = ""

    @property
    def is_us(self) -> bool:
        return self.is_country("US")

    def is_country(self, country: str = "US") -> bool:
        """True when this address geolocates to ``country`` (code or alias)."""
        return self.country_code.upper() == normalize_country(country)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# cache
# ---------------------------------------------------------------------------

_CACHE: Dict[Tuple[str, str], Tuple[float, GeoInfo]] = {}


_CONSENSUS_CACHE: Dict[Tuple[str, str, Tuple[str, ...]], Tuple[float, "GeoConsensus"]] = {}


def clear_cache() -> None:
    """Drop every cached lookup (mainly useful in tests)."""
    _CACHE.clear()
    _CONSENSUS_CACHE.clear()


def _cache_get(key: Tuple[str, str]) -> Optional[GeoInfo]:
    entry = _CACHE.get(key)
    if entry is None:
        return None
    stored_at, info = entry
    if time.monotonic() - stored_at > CACHE_TTL:
        _CACHE.pop(key, None)
        return None
    return info


def _cache_put(key: Tuple[str, str], info: GeoInfo) -> None:
    _CACHE[key] = (time.monotonic(), info)


# ---------------------------------------------------------------------------
# SOCKS5 support for urllib (stdlib has no SOCKS proxy handler)
# ---------------------------------------------------------------------------


def _read_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise GeoLookupError("SOCKS5 proxy closed the connection during handshake")
        chunks += chunk
    return bytes(chunks)


def _socks_destination(host: str, port: int) -> bytes:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        name = host.encode("idna")
        if len(name) > 255:
            raise GeoLookupError(f"Host name too long for SOCKS5: {host!r}")
        payload = b"\x03" + bytes([len(name)]) + name
    else:
        payload = (b"\x01" if address.version == 4 else b"\x04") + address.packed
    return payload + port.to_bytes(2, "big")


def _socks5_connect(
    proxy: Tuple[str, int], host: str, port: int, timeout: float
) -> socket.socket:
    """Blocking SOCKS5 CONNECT (RFC 1928), resolving the name at the proxy."""
    try:
        sock = socket.create_connection(proxy, timeout=timeout)
    except OSError as exc:
        raise GeoLookupError(f"Could not reach SOCKS5 proxy {proxy[0]}:{proxy[1]}: {exc}") from exc
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        if _read_exact(sock, 2) != b"\x05\x00":
            raise GeoLookupError("SOCKS5 proxy rejected anonymous authentication")
        sock.sendall(b"\x05\x01\x00" + _socks_destination(host, port))
        head = _read_exact(sock, 4)
        if head[0] != 5:
            raise GeoLookupError("Unexpected SOCKS5 version in proxy reply")
        if head[1] != 0:
            raise GeoLookupError(f"SOCKS5 CONNECT failed with reply code {head[1]}")
        address_type = head[3]
        if address_type == 1:
            _read_exact(sock, 4)
        elif address_type == 4:
            _read_exact(sock, 16)
        elif address_type == 3:
            _read_exact(sock, _read_exact(sock, 1)[0])
        else:
            raise GeoLookupError(f"Unsupported SOCKS5 address type {address_type}")
        _read_exact(sock, 2)
        return sock
    except BaseException:
        sock.close()
        raise


class _SocksHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args: Any, socks_addr: Optional[Tuple[str, int]] = None, **kwargs: Any) -> None:
        self._socks_addr = socks_addr
        super().__init__(*args, **kwargs)

    def connect(self) -> None:
        self.sock = _socks5_connect(
            self._socks_addr or ("127.0.0.1", 9050), self.host, self.port, self.timeout or DEFAULT_TIMEOUT
        )
        self.sock.settimeout(self.timeout)


class _SocksHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args: Any, socks_addr: Optional[Tuple[str, int]] = None, **kwargs: Any) -> None:
        self._socks_addr = socks_addr
        super().__init__(*args, **kwargs)

    def connect(self) -> None:
        raw = _socks5_connect(
            self._socks_addr or ("127.0.0.1", 9050), self.host, self.port, self.timeout or DEFAULT_TIMEOUT
        )
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


class _SocksHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, socks_addr: Tuple[str, int]) -> None:
        super().__init__()
        self._socks_addr = socks_addr

    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_SocksHTTPConnection, req, socks_addr=self._socks_addr)


class _SocksHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, socks_addr: Tuple[str, int]) -> None:
        super().__init__()
        self._socks_addr = socks_addr

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_SocksHTTPSConnection, req, socks_addr=self._socks_addr)


def _parse_proxy(proxy: str) -> urllib.parse.SplitResult:
    raw = proxy if "://" in proxy else "http://" + proxy
    try:
        parsed = urllib.parse.urlsplit(raw)
        _ = parsed.port
    except ValueError as exc:
        raise GeoLookupError(f"Invalid proxy URL: {proxy!r}") from exc
    if not parsed.hostname:
        raise GeoLookupError(f"Invalid proxy URL: {proxy!r}")
    return parsed


def _build_opener(proxy: Optional[str]) -> urllib.request.OpenerDirector:
    if not proxy:
        # Default handlers, matching the environment (HTTP(S)_PROXY included).
        return urllib.request.build_opener()
    parsed = _parse_proxy(proxy)
    scheme = (parsed.scheme or "http").lower()
    if scheme.startswith("socks"):
        address = (parsed.hostname or "127.0.0.1", parsed.port or 1080)
        return urllib.request.build_opener(
            _SocksHTTPHandler(address), _SocksHTTPSHandler(address)
        )
    host = parsed.hostname or ""
    formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    proxy_url = urllib.parse.urlunsplit(
        (scheme, f"{formatted_host}:{parsed.port or 8080}", "", "", "")
    )
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )


# ---------------------------------------------------------------------------
# providers
# ---------------------------------------------------------------------------


def _http_get(url: str, opener: urllib.request.OpenerDirector, timeout: float) -> bytes:
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        raise GeoLookupError(f"{url} returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
        raise GeoLookupError(f"{url} unreachable: {exc}") from exc


def _fetch_json(url: str, opener: urllib.request.OpenerDirector, timeout: float) -> Dict[str, Any]:
    payload = _http_get(url, opener, timeout)
    try:
        data = json.loads(payload.decode("utf-8", "replace"))
    except ValueError as exc:
        raise GeoLookupError(f"{url} returned invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise GeoLookupError(f"{url} returned unexpected payload")
    return data


def _float_or_none(value: Any) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _lookup_ip_api(ip: Optional[str], opener: Any, timeout: float) -> GeoInfo:
    url = IP_API_URL.format(query=urllib.parse.quote(ip or "", safe=""))
    data = _fetch_json(url, opener, timeout)
    if data.get("status") != "success":
        raise GeoLookupError(f"ip-api.com: {data.get('message') or 'lookup failed'}")
    return GeoInfo(
        ip=str(data.get("query") or ip or ""),
        country=str(data.get("country") or ""),
        country_code=str(data.get("countryCode") or ""),
        region=str(data.get("regionName") or ""),
        city=str(data.get("city") or ""),
        postal_code=str(data.get("zip") or ""),
        latitude=_float_or_none(data.get("lat")),
        longitude=_float_or_none(data.get("lon")),
        timezone=str(data.get("timezone") or ""),
        isp=str(data.get("isp") or ""),
        org=str(data.get("org") or ""),
        asn=str(data.get("as") or ""),
        source="ip-api.com",
    )


def _lookup_ipinfo(ip: Optional[str], opener: Any, timeout: float) -> GeoInfo:
    url = IPINFO_URL if not ip else f"https://ipinfo.io/{urllib.parse.quote(ip, safe='')}/json"
    data = _fetch_json(url, opener, timeout)
    found_ip = str(data.get("ip") or "")
    if not found_ip:
        raise GeoLookupError("ipinfo.io returned no address")
    latitude = longitude = None
    location = data.get("loc")
    if isinstance(location, str) and "," in location:
        lat_text, _, lon_text = location.partition(",")
        latitude, longitude = _float_or_none(lat_text), _float_or_none(lon_text)
    return GeoInfo(
        ip=found_ip,
        country=str(data.get("country") or ""),
        country_code=str(data.get("country") or ""),
        region=str(data.get("region") or ""),
        city=str(data.get("city") or ""),
        postal_code=str(data.get("postal") or ""),
        latitude=latitude,
        longitude=longitude,
        timezone=str(data.get("timezone") or ""),
        org=str(data.get("org") or ""),
        asn=str(data.get("org") or ""),
        source="ipinfo.io",
    )


def _lookup_httpbin(ip: Optional[str], opener: Any, timeout: float) -> GeoInfo:
    if ip:
        raise GeoLookupError("httpbin cannot geolocate a specific address")
    data = _fetch_json(HTTPBIN_IP_URL, opener, timeout)
    origin = data.get("origin")
    if not isinstance(origin, str) or not origin.strip():
        raise GeoLookupError("httpbin.org returned no origin address")
    # Proxied requests may report a comma separated chain; the first entry is ours.
    return GeoInfo(ip=origin.split(",")[0].strip(), source="httpbin.org")


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------


def get_geo(
    ip: Optional[str] = None,
    proxy: Optional[str] = None,
    timeout: float = DEFAULT_TIMEOUT,
    use_cache: bool = True,
) -> GeoInfo:
    """Return geolocation data for ``ip`` (or for the current egress IP).

    ``proxy`` accepts ``http://host:port`` or ``socks5h://host:port``.  Raises
    :class:`GeoLookupError` when every provider fails.
    """
    key = (proxy or "", ip or "")
    if use_cache:
        cached = _cache_get(key)
        if cached is not None:
            return cached

    opener = _build_opener(proxy)
    failures = []
    for name, lookup in (
        ("ip-api.com", _lookup_ip_api),
        ("ipinfo.io", _lookup_ipinfo),
        ("httpbin.org", _lookup_httpbin),
    ):
        try:
            info = lookup(ip, opener, timeout)
        except GeoLookupError as exc:
            failures.append(f"{name}: {exc}")
            continue
        if not info.ip:
            failures.append(f"{name}: empty address")
            continue
        if use_cache:
            _cache_put(key, info)
        return info
    raise GeoLookupError("all geolocation providers failed — " + "; ".join(failures))


def trace_lookup(timeout: float = TRACE_TIMEOUT) -> GeoInfo:
    """Public IP and country from Cloudflare's trace endpoint.

    The URL is an IP literal, so this answers even while host name resolution is
    broken — the state a hijacked tunnel leaves behind.  Only the address and
    the country code are available; every other field stays empty.
    """
    request = urllib.request.Request(
        TRACE_URL, headers={"User-Agent": USER_AGENT, "Accept": "text/plain"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = response.read(TRACE_MAX_BYTES)
    except (
        urllib.error.URLError,
        OSError,
        http.client.HTTPException,
        ValueError,
    ) as exc:
        raise GeoLookupError(f"{TRACE_URL} unreachable: {exc}") from exc

    fields: Dict[str, str] = {}
    for line in payload.decode("utf-8", "replace").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            fields[key.strip()] = value.strip()

    ip = fields.get("ip")
    loc = fields.get("loc")
    if not ip or not loc:
        raise GeoLookupError(f"{TRACE_URL} returned no ip/loc")
    return GeoInfo(
        ip=ip,
        country=loc.upper(),
        country_code=loc.upper(),
        source="cloudflare-trace",
    )


# ---------------------------------------------------------------------------
# multi-source consensus
# ---------------------------------------------------------------------------

#: Sources queried by :func:`get_geo_consensus`, in tie-break priority order.
#: ``cloudflare-trace`` only knows the caller's own egress address.
CONSENSUS_SOURCES: Tuple[str, ...] = ("ip-api.com", "ipinfo.io", "cloudflare-trace")

_CONSENSUS_LOOKUPS: Dict[str, str] = {
    "ip-api.com": "_lookup_ip_api",
    "ipinfo.io": "_lookup_ipinfo",
    "cloudflare-trace": "_lookup_trace",
}

_ASN_RE = re.compile(r"^\s*(AS\d+)\b\s*(.*)$", re.IGNORECASE)


def parse_asn(text: Optional[str]) -> Tuple[str, str]:
    """``"AS13335 Cloudflare, Inc."`` -> ``("AS13335", "Cloudflare, Inc.")``."""
    match = _ASN_RE.match(str(text or ""))
    if not match:
        return "", str(text or "").strip()
    return match.group(1).upper(), match.group(2).strip()


def _lookup_trace(ip: Optional[str], opener: Any, timeout: float) -> GeoInfo:
    """Cloudflare trace through ``opener`` (so a proxy applies); egress only."""
    if ip:
        raise GeoLookupError("cloudflare-trace cannot geolocate a specific address")
    request = urllib.request.Request(
        TRACE_URL, headers={"User-Agent": USER_AGENT, "Accept": "text/plain"}
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            payload = response.read(TRACE_MAX_BYTES)
    except urllib.error.HTTPError as exc:
        raise GeoLookupError(f"{TRACE_URL} returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as exc:
        raise GeoLookupError(f"{TRACE_URL} unreachable: {exc}") from exc
    fields: Dict[str, str] = {}
    for line in payload.decode("utf-8", "replace").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            fields[key.strip()] = value.strip()
    found_ip, loc = fields.get("ip"), fields.get("loc")
    if not found_ip or not loc:
        raise GeoLookupError(f"{TRACE_URL} returned no ip/loc")
    return GeoInfo(ip=found_ip, country=loc.upper(), country_code=loc.upper(), source="cloudflare-trace")


@dataclass(frozen=True)
class GeoConsensus:
    """Majority-vote country across several geolocation sources.

    ``confident`` means at least two sources answered and a strict majority
    of them agree.  ``info`` is the most detailed answer that agrees with the
    winning country, with ``country_code`` set to the consensus value.
    """

    ip: str
    country_code: str
    country: str
    votes: int
    answered: int
    queried: int
    confident: bool
    asn: str = ""
    as_org: str = ""
    org: str = ""
    isp: str = ""
    info: Optional[GeoInfo] = None
    sources: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    @property
    def agreement(self) -> float:
        return round(self.votes / self.answered, 3) if self.answered else 0.0

    def is_country(self, country: str = "US") -> bool:
        return self.country_code.upper() == normalize_country(country)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "country_code": self.country_code,
            "country": self.country,
            "votes": self.votes,
            "answered": self.answered,
            "queried": self.queried,
            "agreement": self.agreement,
            "confident": self.confident,
            "asn": self.asn,
            "as_org": self.as_org,
            "org": self.org,
            "isp": self.isp,
            "info": self.info.to_dict() if self.info is not None else None,
            "sources": {k: dict(v) for k, v in self.sources.items()},
        }


def _detail_rank(info: GeoInfo) -> int:
    return sum(bool(v) for v in (info.city, info.region, info.isp, info.org, info.asn, info.timezone))


def get_geo_consensus(
    ip: Optional[str] = None,
    proxy: Optional[str] = None,
    timeout: float = DEFAULT_TIMEOUT,
    use_cache: bool = True,
    sources: Optional[Sequence[str]] = None,
) -> GeoConsensus:
    """Query 2-3 geolocation sources in parallel and majority-vote the country.

    ``sources`` picks from :data:`CONSENSUS_SOURCES` (default: all that can
    answer; ``cloudflare-trace`` is skipped for a specific ``ip``).  Ties go to
    the earlier source.  Raises :class:`GeoLookupError` when none answers.
    """
    wanted = [str(name) for name in (sources or CONSENSUS_SOURCES) if name in _CONSENSUS_LOOKUPS]
    if ip:
        wanted = [name for name in wanted if name != "cloudflare-trace"]
    if not wanted:
        raise GeoLookupError("no usable geolocation sources selected")
    key = (proxy or "", ip or "", tuple(wanted))
    if use_cache:
        entry = _CONSENSUS_CACHE.get(key)
        if entry is not None and time.monotonic() - entry[0] <= CACHE_TTL:
            return entry[1]

    def _run(name: str) -> Tuple[str, Optional[GeoInfo], Optional[str]]:
        lookup: Callable[..., GeoInfo] = globals()[_CONSENSUS_LOOKUPS[name]]
        try:
            # One opener per thread: OpenerDirector is not documented thread-safe.
            info = lookup(ip, _build_opener(proxy), timeout)
        except GeoLookupError as exc:
            return name, None, str(exc)
        except Exception as exc:  # a malformed answer must not sink the vote
            return name, None, f"{type(exc).__name__}: {exc}"
        if not info.ip or not str(info.country_code or "").strip():
            return name, None, "no country in answer"
        return name, info, None

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(wanted)) as pool:
        outcomes = list(pool.map(_run, wanted))

    answers: List[Tuple[str, GeoInfo]] = []
    report: Dict[str, Dict[str, Any]] = {}
    for name, info, error in outcomes:
        if info is None:
            report[name] = {"ok": False, "error": error}
            continue
        code = info.country_code.strip().upper()
        answers.append((name, info))
        report[name] = {"ok": True, "country_code": code, "ip": info.ip}
    if not answers:
        raise GeoLookupError(
            "all geolocation providers failed — "
            + "; ".join(f"{k}: {v.get('error')}" for k, v in report.items())
        )

    tally: Dict[str, int] = {}
    for _name, info in answers:
        code = info.country_code.strip().upper()
        tally[code] = tally.get(code, 0) + 1
    order = {name: idx for idx, name in enumerate(wanted)}
    first_seen: Dict[str, int] = {}
    for name, info in answers:
        code = info.country_code.strip().upper()
        first_seen[code] = min(first_seen.get(code, 99), order.get(name, 99))
    winner = min(tally, key=lambda c: (-tally[c], first_seen[c]))
    agreeing = [info for _n, info in answers if info.country_code.strip().upper() == winner]
    best = max(agreeing, key=lambda info: (_detail_rank(info), -order.get(info.source, 99)))
    merged = GeoInfo(**{**best.to_dict(), "country_code": winner})

    asn = as_org = ""
    for candidate in [best] + agreeing:
        for text in (candidate.asn, candidate.org):
            num, name = parse_asn(text)
            if num:
                asn, as_org = num, name
                break
        if asn:
            break
    org = next((i.org for i in [best] + agreeing if i.org), "")
    isp = next((i.isp for i in [best] + agreeing if i.isp), "")
    country = next(
        (i.country for i in agreeing if i.country and i.country.upper() != winner),
        SUPPORTED_COUNTRIES.get(winner, winner),
    )
    votes, answered = tally[winner], len(answers)
    result = GeoConsensus(
        ip=merged.ip,
        country_code=winner,
        country=country,
        votes=votes,
        answered=answered,
        queried=len(wanted),
        confident=answered >= 2 and votes * 2 > answered,
        asn=asn,
        as_org=as_org,
        org=org,
        isp=isp,
        info=merged,
        sources=report,
    )
    if use_cache:
        _CONSENSUS_CACHE[key] = (time.monotonic(), result)
    return result


def get_public_ip(
    proxy: Optional[str] = None,
    timeout: float = DEFAULT_TIMEOUT,
    use_cache: bool = True,
) -> str:
    """Return the current public IP address as seen through ``proxy``."""
    return get_geo(None, proxy=proxy, timeout=timeout, use_cache=use_cache).ip


def is_us_ip(
    proxy: Optional[str] = None,
    timeout: float = DEFAULT_TIMEOUT,
    use_cache: bool = True,
) -> bool:
    """True when the egress address geolocates to the United States."""
    return is_country_ip("US", proxy=proxy, timeout=timeout, use_cache=use_cache)


def is_country_ip(
    country: str = "US",
    proxy: Optional[str] = None,
    timeout: float = DEFAULT_TIMEOUT,
    use_cache: bool = True,
) -> bool:
    """True when the egress address geolocates to ``country``.

    ``country`` is normalised up front, so an unknown value raises
    :class:`ValueError` instead of silently returning ``False``.
    """
    target = normalize_country(country)
    try:
        info = get_geo(None, proxy=proxy, timeout=timeout, use_cache=use_cache)
    except GeoLookupError:
        return False
    return info.is_country(target)
