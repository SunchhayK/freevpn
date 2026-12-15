"""Apple configuration profiles (``.mobileconfig``) for the FreeVPN gateway.

:func:`build_apple_relay_mobileconfig` builds a ``com.apple.relay.managed``
profile. iOS 17+ and macOS 14+ install it by hand (no MDM or supervision) and
then send every TCP flow, except excluded domains, through the gateway's
``freevpn-relay`` server as authenticated HTTP/2 ``CONNECT`` streams. No VPN
app is needed, and the relay can be switched off in Settings.

Standard library only.
"""

from __future__ import annotations

import base64
import ipaddress
import plistlib
import re
import urllib.parse
import uuid
from typing import Iterable, List, Sequence

__all__ = [
    "MOBILECONFIG_CONTENT_TYPE",
    "PROFILE_IDENTIFIER",
    "PROFILE_VERSION",
    "PROFILE_VERSION_HEADER",
    "RELAY_PAYLOAD_IDENTIFIER",
    "RELAY_BASIC_USER",
    "build_apple_relay_mobileconfig",
    "clean_hostname",
    "relay_url",
]

MOBILECONFIG_CONTENT_TYPE = "application/x-apple-aspen-config"
PROFILE_IDENTIFIER = "com.freevpn.relay.profile"
RELAY_PAYLOAD_IDENTIFIER = "com.freevpn.relay.managed"
#: Basic auth user name ``freevpn-relay`` expects with the relay key.
RELAY_BASIC_USER = "freevpn"
#: Version of the relay profile this gateway hands out. Bump it whenever the
#: payload changes in a way installed phones must pick up by reinstalling.
#: v2 added ``AllowDNSFailover``, the wider local/captive exclusions and the
#: version header itself; profiles without the header count as v1.
PROFILE_VERSION = 2
#: Header each relay CONNECT carries so freevpn-relay (and the gateway it
#: reports to) can tell an outdated installed profile from a current one.
PROFILE_VERSION_HEADER = "X-FreeVPN-Profile-Version"
#: Always reached directly, never through the relay. freevpn-relay refuses
#: private, link-local and CGNAT destinations, so names that resolve there
#: (mDNS ``.local``, home-router suffixes, Tailscale's ``ts.net``) would only
#: fail through it. ``captive.apple.com`` stays direct so iOS can detect and
#: log in to captive Wi-Fi portals while the relay is on. Router setup names
#: (``fritz.box``, ``router.asus.com``, ``tplinkwifi.net``, ``mywifiext.net``)
#: and Plex's ``plex.direct`` resolve to LAN addresses too.
DEFAULT_EXCLUDED_DOMAINS = (
    "localhost",
    "local",
    "lan",
    "home",
    "home.arpa",
    "internal",
    "intranet",
    "corp",
    "private",
    "localdomain",
    "localnet",
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "ts.net",
    "plex.direct",
    "fritz.box",
    "router.asus.com",
    "tplinkwifi.net",
    "mywifiext.net",
)

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_UUID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://freevpn.invalid/apple-relay")


def clean_hostname(value: str, *, allow_ip: bool = True) -> str:
    """Return ``value`` as a lowercase DNS hostname (or IPv4 literal if ``allow_ip``).

    Raises ``ValueError`` for anything carrying a scheme, path, port,
    credentials, whitespace or other characters a hostname cannot hold.
    """
    host = str(value or "").strip().lower().rstrip(".")
    if not host or len(host) > 253:
        raise ValueError("relay host must be a hostname")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if ip.version != 4 or not allow_ip:
            raise ValueError("relay host must be a hostname or IPv4 address")
        return host
    labels = host.split(".")
    if not all(_LABEL.match(label) for label in labels):
        raise ValueError(f"invalid hostname: {value!r}")
    return host


def relay_url(relay_host: str, relay_port: int = 443) -> str:
    """``https://host/`` (or ``https://host:port/``) for ``HTTP2RelayURL``."""
    host = clean_hostname(relay_host)
    port = int(relay_port)
    if not 0 < port < 65536:
        raise ValueError("relay port must be 1-65535")
    netloc = host if port == 443 else f"{host}:{port}"
    return urllib.parse.urlunsplit(("https", netloc, "/", "", ""))


def _excluded(relay_host: str, extra: Iterable[str]) -> List[str]:
    domains = set(DEFAULT_EXCLUDED_DOMAINS)
    try:
        domains.add(clean_hostname(relay_host, allow_ip=False))
    except ValueError:
        pass  # an IPv4 relay host is not a domain; nothing to exclude
    for raw in extra:
        if raw is None or not str(raw).strip():
            continue
        domains.add(clean_hostname(str(raw), allow_ip=False))
    return sorted(domains)


def _payload_uuid(relay_host: str, kind: str) -> str:
    # Deterministic per host: reinstalling replaces the profile in place.
    return str(uuid.uuid5(_UUID_NAMESPACE, f"{kind}:{relay_host}")).upper()


def build_apple_relay_mobileconfig(
    *,
    relay_host: str,
    relay_key: str,
    relay_port: int = 443,
    excluded_domains: Sequence[str] = (),
    display_name: str = "FreeVPN",
) -> bytes:
    """Return an XML ``.mobileconfig`` that routes all traffic via the relay.

    ``MatchDomains`` is left out on purpose so every domain not listed in
    ``ExcludedDomains`` goes through the relay. The relay host itself,
    :data:`DEFAULT_EXCLUDED_DOMAINS` and ``excluded_domains`` (e.g. the
    gateway's own PWA host) stay direct.

    ``AllowDNSFailover`` (iOS/macOS 26+, ignored by older systems) lets a DNS
    lookup that fails through the relay fall back to the system resolver,
    so a relay that is down or tearing down never breaks name resolution
    for Wi-Fi logins and local hosts.

    Every CONNECT carries :data:`PROFILE_VERSION_HEADER`. The payload UUIDs
    and identifiers stay fixed per host, so installing a newer version
    replaces the old profile in place.
    """
    host = clean_hostname(relay_host)
    key = str(relay_key or "").strip()
    if not key:
        raise ValueError("relay key is required")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key):
        raise ValueError("relay key must not contain whitespace or control characters")
    name = str(display_name or "FreeVPN").strip() or "FreeVPN"
    basic = base64.b64encode(f"{RELAY_BASIC_USER}:{key}".encode("utf-8")).decode("ascii")

    relay_payload = {
        "PayloadType": "com.apple.relay.managed",
        "PayloadVersion": 1,
        "PayloadIdentifier": RELAY_PAYLOAD_IDENTIFIER,
        "PayloadUUID": _payload_uuid(host, "relay"),
        "PayloadDisplayName": name,
        "UIToggleEnabled": True,
        "AllowDNSFailover": True,
        "ExcludedDomains": _excluded(host, excluded_domains),
        "Relays": [
            {
                "HTTP2RelayURL": relay_url(host, relay_port),
                "AdditionalHTTPHeaderFields": {
                    "Proxy-Authorization": f"Basic {basic}",
                    "X-FreeVPN-Relay-Key": key,
                    PROFILE_VERSION_HEADER: str(PROFILE_VERSION),
                },
            }
        ],
    }
    profile = {
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": PROFILE_IDENTIFIER,
        "PayloadUUID": _payload_uuid(host, "profile"),
        "PayloadDisplayName": name,
        "PayloadOrganization": "FreeVPN",
        "PayloadDescription": (
            f"Routes Safari and app traffic through your FreeVPN gateway ({host}) "
            "over encrypted HTTPS/2. Turn it on or off in Settings > General > "
            "VPN & Device Management."
        ),
        "PayloadContent": [relay_payload],
    }
    return plistlib.dumps(profile, fmt=plistlib.FMT_XML, sort_keys=True)
