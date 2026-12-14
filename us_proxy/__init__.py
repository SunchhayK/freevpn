"""us_proxy — free egress options for macOS with a local forward proxy.

Public surface:

* :mod:`us_proxy.geo` — public IP / geolocation checks, with proxy support and
  country selection (:data:`SUPPORTED_COUNTRIES`, :func:`normalize_country`).
* :mod:`us_proxy.vpngate` — VPNGate CSV client and OpenVPN profile export.
* :mod:`us_proxy.tor_backend` — Tor daemon restricted to a country's exit nodes.
* :mod:`us_proxy.system_proxy` — macOS ``networksetup`` integration.
* :mod:`us_proxy.pool` — free HTTP proxy scraping and validation.
* :mod:`us_proxy.server` — asyncio HTTP/HTTPS forward proxy.
* :mod:`us_proxy.share` — serve one exported profile over the LAN.
* :mod:`us_proxy.vpn_backend` — system-wide OpenVPN tunnel over VPNGate.
"""

from __future__ import annotations

from . import privileged_helper
from .geo import (
    DEFAULT_TIMEOUT,
    SUPPORTED_COUNTRIES,
    COUNTRY_ALIASES,
    COUNTRY_REGIONS,
    GeoInfo,
    GeoLookupError,
    country_name,
    country_region,
    get_geo,
    get_public_ip,
    is_country_ip,
    is_us_ip,
    list_supported_countries,
    normalize_country,
)
from .pool import Proxy, ProxyPool, geonode_url, proxyscrape_url
from .server import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    PortInUseError,
    ProxyServerError,
    USProxyServer,
    read_state,
    run_server,
)
from .share import ProfileServer, local_ip, profile_url, serve_profile
from .system_proxy import (
    SystemProxyError,
    disable_system_proxy,
    enable_system_proxy,
    get_active_service,
    get_system_proxy_status,
)
from .tor_backend import (
    TorBackend,
    TorError,
    TorExitError,
    TorNotFoundError,
    tor_available,
)
from .vpngate import (
    VpnGateError,
    VpnGateServer,
    OpenVpnNotFoundError,
    embed_credentials,
    export_ovpn,
    fetch_servers,
    get_servers,
    get_us_servers,
    list_available_countries,
    openvpn_available,
    require_openvpn,
)
from .vpn_backend import (
    EGRESS_DOWN,
    EGRESS_NOT_US,
    EGRESS_UNKNOWN,
    EGRESS_US,
    VpnBackend,
    VpnBackendError,
    openvpn_path,
)

__version__ = "3.3.0"

__all__ = [
    "__version__",
    "privileged_helper",
    # geo
    "DEFAULT_TIMEOUT",
    "SUPPORTED_COUNTRIES",
    "COUNTRY_ALIASES",
    "COUNTRY_REGIONS",
    "GeoInfo",
    "GeoLookupError",
    "country_name",
    "country_region",
    "get_geo",
    "get_public_ip",
    "is_country_ip",
    "is_us_ip",
    "list_supported_countries",
    "normalize_country",
    # vpngate
    "VpnGateError",
    "VpnGateServer",
    "OpenVpnNotFoundError",
    "embed_credentials",
    "export_ovpn",
    "fetch_servers",
    "get_servers",
    "get_us_servers",
    "list_available_countries",
    "openvpn_available",
    "require_openvpn",
    # tor
    "TorBackend",
    "TorError",
    "TorExitError",
    "TorNotFoundError",
    "tor_available",
    # system proxy
    "SystemProxyError",
    "disable_system_proxy",
    "enable_system_proxy",
    "get_active_service",
    "get_system_proxy_status",
    # vpn tunnel
    "EGRESS_DOWN",
    "EGRESS_NOT_US",
    "EGRESS_UNKNOWN",
    "EGRESS_US",
    "VpnBackend",
    "VpnBackendError",
    "openvpn_path",
    # pool
    "Proxy",
    "ProxyPool",
    "geonode_url",
    "proxyscrape_url",
    # server
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "PortInUseError",
    "ProxyServerError",
    "USProxyServer",
    "read_state",
    "run_server",
    # share
    "ProfileServer",
    "local_ip",
    "profile_url",
    "serve_profile",
]
