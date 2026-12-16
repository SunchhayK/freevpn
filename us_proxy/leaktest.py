"""IP, IPv6, DNS and WebRTC leak tests behind ``us-proxy leaktest``.

Standard library only. Egress is read from Cloudflare's trace endpoint by
address literal (``1.1.1.1`` for IPv4, ``2606:4700:4700::1111`` for IPv6), so
each family is tested on its own and neither probe depends on DNS. DNS leaks
are found by asking "whoami" names whose authoritative servers answer with the
address of the recursive resolver that asked: Google's
``o-o.myaddr.l.google.com`` TXT (sent straight to the system nameserver with
the small DNS client below) and Akamai's ``whoami.akamai.net`` A (through the
OS resolver). The resolver addresses are then geolocated with :mod:`geo`.

Results use the same check shape as :mod:`diagnostics`.
"""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import geo
from .diagnostics import FAIL, PASS, WARN, CheckResult, CheckSpec, build_report, run_checks

__all__ = [
    "DnsError",
    "DnsRecord",
    "DnsResponse",
    "QTYPE_A",
    "QTYPE_AAAA",
    "QTYPE_TXT",
    "encode_name",
    "build_query",
    "parse_response",
    "dns_query",
    "system_nameservers",
    "resolver_egress",
    "LeakContext",
    "resolve_context",
    "leaktest_specs",
    "run_leaktest",
    "gateway_context",
    "trace",
]

QTYPE_A = 1
QTYPE_CNAME = 5
QTYPE_TXT = 16
QTYPE_AAAA = 28
QCLASS_IN = 1

GOOGLE_WHOAMI = "o-o.myaddr.l.google.com"
AKAMAI_WHOAMI = "whoami.akamai.net"
ECS_PREFIX = "edns0-client-subnet"

TRACE_V4_URL = "https://1.1.1.1/cdn-cgi/trace"
TRACE_V6_URL = "https://[2606:4700:4700::1111]/cdn-cgi/trace"
TRACE_MAX_BYTES = 4096
DNS_TIMEOUT = 3.0
HTTP_TIMEOUT = 6.0
MAX_NAMESERVERS = 2
MAX_RESOLVERS = 3
GEO_TIMEOUT = 3.0
#: Two nameserver queries plus the OS lookup, then a few geolocations.
DNS_LEAK_BUDGET = 15.0

MODE_PROXY = "proxy"
MODE_TUNNEL = "tunnel"
MODE_GATEWAY = "gateway"
MODE_GATEWAY_IDLE = "gateway-idle"
MODE_DIRECT = "direct"


# ---------------------------------------------------------------------------
# minimal DNS client (RFC 1035 over UDP, TCP fallback on truncation)
# ---------------------------------------------------------------------------


class DnsError(RuntimeError):
    """Raised for malformed, mismatched or failed DNS exchanges."""


@dataclass(frozen=True)
class DnsRecord:
    name: str
    rtype: int
    ttl: int
    data: str


@dataclass
class DnsResponse:
    txid: int
    rcode: int
    truncated: bool
    answers: List[DnsRecord] = field(default_factory=list)

    def values(self, rtype: int) -> List[str]:
        return [record.data for record in self.answers if record.rtype == rtype]


def encode_name(name: str) -> bytes:
    """Encode a dotted name as DNS labels; IDNA for non-ASCII labels."""
    out = bytearray()
    if not name.strip("."):
        return b"\x00"  # the root name
    for label in name.strip(".").split("."):
        if not label:
            raise DnsError(f"empty label in {name!r}")
        raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
        if len(raw) > 63:
            raise DnsError(f"label too long in {name!r}")
        out += bytes([len(raw)]) + raw
    out += b"\x00"
    if len(out) > 255:
        raise DnsError(f"name too long: {name!r}")
    return bytes(out)


def build_query(name: str, qtype: int, *, txid: Optional[int] = None) -> Tuple[int, bytes]:
    """Return ``(txid, packet)`` for a recursive single-question query."""
    if txid is None:
        txid = secrets.randbits(16)
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    return txid & 0xFFFF, header + encode_name(name) + struct.pack("!HH", qtype, QCLASS_IN)


def _read_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    end: Optional[int] = None
    jumps = 0
    while True:
        if offset >= len(data):
            raise DnsError("name runs past the packet")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DnsError("truncated compression pointer")
            if end is None:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            jumps += 1
            if jumps > 32:
                raise DnsError("compression pointer loop")
            continue
        if length & 0xC0:
            raise DnsError("unsupported label type")
        offset += 1
        if length == 0:
            break
        if offset + length > len(data):
            raise DnsError("label runs past the packet")
        labels.append(data[offset : offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels), (end if end is not None else offset)


def _rdata_text(data: bytes, rtype: int, start: int, length: int) -> str:
    rdata = data[start : start + length]
    if rtype == QTYPE_A and length == 4:
        return str(ipaddress.IPv4Address(rdata))
    if rtype == QTYPE_AAAA and length == 16:
        return str(ipaddress.IPv6Address(rdata))
    if rtype == QTYPE_TXT:
        parts, pos = [], 0
        while pos < len(rdata):
            size = rdata[pos]
            if pos + 1 + size > len(rdata):
                raise DnsError("truncated TXT string")
            parts.append(rdata[pos + 1 : pos + 1 + size].decode("utf-8", "replace"))
            pos += 1 + size
        return "".join(parts)
    if rtype == QTYPE_CNAME:
        return _read_name(data, start)[0]
    return rdata.hex()


def parse_response(data: bytes, txid: Optional[int] = None) -> DnsResponse:
    """Parse a DNS response; raises :class:`DnsError` on malformed input."""
    if len(data) < 12:
        raise DnsError("response shorter than a DNS header")
    rid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if txid is not None and rid != txid:
        raise DnsError("transaction id mismatch")
    if not flags & 0x8000:
        raise DnsError("packet is not a response")
    offset = 12
    for _ in range(qdcount):
        _name, offset = _read_name(data, offset)
        offset += 4
        if offset > len(data):
            raise DnsError("truncated question")
    answers: List[DnsRecord] = []
    for _ in range(ancount):
        name, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            raise DnsError("truncated resource record")
        rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(data):
            raise DnsError("truncated rdata")
        answers.append(DnsRecord(name, rtype, ttl, _rdata_text(data, rtype, offset, rdlength)))
        offset += rdlength
    return DnsResponse(txid=rid, rcode=flags & 0x000F, truncated=bool(flags & 0x0200), answers=answers)


def _family(server: str) -> int:
    return socket.AF_INET6 if ":" in server else socket.AF_INET


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise DnsError("connection closed mid-response")
        buf += chunk
    return bytes(buf)


def _query_tcp(server: str, packet: bytes, txid: int, port: int, timeout: float) -> DnsResponse:
    with socket.socket(_family(server), socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, port))
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        (size,) = struct.unpack("!H", _recv_exact(sock, 2))
        return parse_response(_recv_exact(sock, size), txid)


def _query_udp(server: str, packet: bytes, txid: int, port: int, timeout: float) -> DnsResponse:
    with socket.socket(_family(server), socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, port))  # connected UDP drops datagrams from other hosts
        sock.send(packet)
        while True:
            data = sock.recv(4096)
            try:
                return parse_response(data, txid)
            except DnsError as exc:
                if "transaction id" not in str(exc):
                    raise


def dns_query(
    server: str, name: str, qtype: int, *, timeout: float = DNS_TIMEOUT, port: int = 53
) -> DnsResponse:
    """Ask ``server`` for ``name``/``qtype`` over UDP, retrying over TCP if truncated."""
    txid, packet = build_query(name, qtype)
    try:
        response = _query_udp(server, packet, txid, port, timeout)
    except socket.timeout as exc:
        raise DnsError(f"{server} did not answer within {timeout:g}s") from exc
    except OSError as exc:
        raise DnsError(f"{server}: {exc}") from exc
    if response.truncated:
        try:
            response = _query_tcp(server, packet, txid, port, timeout)
        except OSError as exc:
            raise DnsError(f"{server} (tcp): {exc}") from exc
    if response.rcode != 0:
        raise DnsError(f"{server} answered rcode {response.rcode} for {name}")
    return response


def system_nameservers(path: str | Path = "/etc/resolv.conf") -> List[str]:
    """Nameserver addresses from ``resolv.conf`` (scope ids dropped)."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    servers: List[str] = []
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            address = parts[1].split("%", 1)[0]
            try:
                ipaddress.ip_address(address)
            except ValueError:
                continue
            if address not in servers:
                servers.append(address)
    return servers


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _os_resolve_whoami() -> List[str]:
    # getaddrinfo has no timeout of its own; the caller's check deadline bounds it.
    infos = socket.getaddrinfo(AKAMAI_WHOAMI, None, socket.AF_INET, socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def resolver_egress(
    nameservers: Optional[Sequence[str]] = None,
    *,
    timeout: float = DNS_TIMEOUT,
    use_os_resolver: bool = True,
) -> Dict[str, Any]:
    """Find the public addresses our DNS lookups egress from.

    Returns ``{"nameservers", "resolvers", "ecs", "errors"}``; never raises.
    """
    servers = list(nameservers if nameservers is not None else system_nameservers())
    resolvers: List[str] = []
    ecs = ""
    errors: List[str] = []
    for server in servers[:MAX_NAMESERVERS]:
        try:
            response = dns_query(server, GOOGLE_WHOAMI, QTYPE_TXT, timeout=timeout)
        except DnsError as exc:
            errors.append(str(exc))
            continue
        for value in response.values(QTYPE_TXT):
            value = value.strip()
            if value.startswith(ECS_PREFIX):
                ecs = value[len(ECS_PREFIX) :].strip()
            elif _is_ip(value) and value not in resolvers:
                resolvers.append(value)
    if use_os_resolver:
        try:
            for address in _os_resolve_whoami():
                if address not in resolvers:
                    resolvers.append(address)
        except (OSError, UnicodeError) as exc:
            errors.append(f"{AKAMAI_WHOAMI}: {exc}")
    return {"nameservers": servers, "resolvers": resolvers, "ecs": ecs, "errors": errors}


# ---------------------------------------------------------------------------
# egress probes
# ---------------------------------------------------------------------------


def _opener(proxy: Optional[str]) -> urllib.request.OpenerDirector:
    # Reuse geo's opener so http:// and socks5h:// proxies behave like 'status'.
    return geo._build_opener(proxy)


def trace(url: str, proxy: Optional[str] = None, timeout: float = HTTP_TIMEOUT) -> Dict[str, str]:
    """Fetch a Cloudflare trace URL and return its ``key=value`` fields."""
    request = urllib.request.Request(url, headers={"User-Agent": geo.USER_AGENT})
    with _opener(proxy).open(request, timeout=timeout) as response:
        payload = response.read(TRACE_MAX_BYTES)
    fields: Dict[str, str] = {}
    for line in payload.decode("utf-8", "replace").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields[key.strip()] = value.strip()
    if not fields.get("ip"):
        raise OSError(f"{url} returned no ip")
    return fields


def _geo_country(ip: str, timeout: float) -> str:
    return geo.get_geo(ip=ip, timeout=timeout).country_code.upper()


def _country_label(code: str) -> str:
    """Display name for ``code``; Cloudflare's ``T1`` (Tor) or ``XX`` must not raise."""
    special = {"": "unknown", "XX": "unknown", "T1": "Tor exit"}
    if (code or "").upper() in special:
        return special[(code or "").upper()]
    try:
        return geo.country_name(code)
    except ValueError:
        return code


def _safe_country(value: Any, default: str = "US") -> str:
    try:
        return geo.normalize_country(value or default)
    except ValueError:
        return default


# ---------------------------------------------------------------------------
# context + checks
# ---------------------------------------------------------------------------


@dataclass
class LeakContext:
    """What is being tested: the expected egress country and how traffic leaves."""

    country: str = "US"
    proxy: Optional[str] = None
    mode: str = MODE_DIRECT
    killswitch: Optional[bool] = None
    nameservers: Optional[List[str]] = None
    timeout: float = HTTP_TIMEOUT


def resolve_context(
    *, proxy: Optional[str] = None, country: Optional[str] = None
) -> LeakContext:
    """Pick the mode and expected country from flags and the running tunnel.

    Raises :class:`ValueError` for an unknown ``country``.
    """
    expected = geo.normalize_country(country) if country else ""
    tunnel: Dict[str, Any] = {}
    if not proxy:
        try:
            from .vpn_backend import VpnBackend

            tunnel = VpnBackend().status(check_egress=False)
        except Exception:
            tunnel = {}
    if proxy:
        if not expected:
            from . import server

            try:
                expected = _safe_country(server.read_state().get("country"))
            except Exception:
                expected = "US"
        return LeakContext(country=expected, proxy=proxy, mode=MODE_PROXY)
    if tunnel.get("running"):
        firewall = tunnel.get("firewall")
        return LeakContext(
            country=expected or _safe_country(tunnel.get("target_country")),
            mode=MODE_TUNNEL,
            killswitch=None if firewall is None else bool(firewall),
        )
    return LeakContext(country=expected or "US", mode=MODE_DIRECT)


def _mismatch_hint(ctx: LeakContext) -> str:
    if ctx.mode == MODE_PROXY:
        return f"The proxy is not exiting in {ctx.country}; try 'us-proxy pool refresh -c {ctx.country}' or restart it."
    if ctx.mode == MODE_TUNNEL:
        return "The tunnel is up but not carrying this traffic; run 'us-proxy vpn rotate'."
    if ctx.mode == MODE_GATEWAY:
        return "Rotate to another relay from the web app."
    if ctx.mode == MODE_GATEWAY_IDLE:
        return "The gateway VPN is disconnected; connect to a country from the web app."
    return f"Nothing is protecting this traffic: run 'us-proxy vpn start -c {ctx.country}' or pass --proxy."


def check_ipv4(ctx: LeakContext) -> CheckResult:
    try:
        fields = trace(TRACE_V4_URL, ctx.proxy, ctx.timeout)
        ip, code, source = fields["ip"], (fields.get("loc") or "").upper(), "cloudflare-trace"
    except Exception as trace_exc:
        try:
            info = geo.get_geo(proxy=ctx.proxy, timeout=ctx.timeout, use_cache=False)
        except Exception as exc:
            return WARN, f"could not read the IPv4 egress: {trace_exc}; {exc}", "Check your connection and run it again."
        ip, code, source = info.ip, info.country_code.upper(), info.source
    detail = f"{ip} in {code or '?'} ({_country_label(code)}), expected {ctx.country}; via {source}"
    if code == ctx.country:
        return PASS, detail, ""
    return FAIL, detail, _mismatch_hint(ctx)


def check_ipv6(ctx: LeakContext) -> CheckResult:
    try:
        fields = trace(TRACE_V6_URL, ctx.proxy, ctx.timeout)
    except Exception:
        if ctx.mode == MODE_PROXY:
            return PASS, "the proxy has no IPv6 egress", ""
        return PASS, "no IPv6 egress, so nothing can leak over IPv6", ""
    ip = fields.get("ip", "?")
    code = (fields.get("loc") or "").upper()
    detail = f"IPv6 egress {ip} in {code or '?'}"
    if ctx.mode in (MODE_TUNNEL, MODE_GATEWAY):
        # Every relay is IPv4-only, so any IPv6 egress went around the tunnel.
        return (
            FAIL,
            detail + ", outside the IPv4-only tunnel",
            "Re-enable the kill switch (it blocks IPv6), or turn IPv6 off: 'networksetup -setv6off Wi-Fi'.",
        )
    if code == ctx.country:
        return PASS, detail + f", matches {ctx.country}", ""
    return FAIL, detail + f", expected {ctx.country}", _mismatch_hint(ctx)


def check_dns(ctx: LeakContext) -> CheckResult:
    found = resolver_egress(ctx.nameservers, timeout=min(DNS_TIMEOUT, ctx.timeout))
    resolvers = found["resolvers"]
    if not resolvers:
        reason = "; ".join(found["errors"][:2]) or "no whoami answer"
        return (
            WARN,
            f"could not identify the DNS resolver egress ({reason})",
            "Run it again; some networks block direct DNS to the whoami servers.",
        )
    placed: List[str] = []
    outside: List[str] = []
    unknown: List[str] = []
    for address in resolvers[:MAX_RESOLVERS]:
        try:
            code = _geo_country(address, GEO_TIMEOUT)
        except Exception:
            code = ""
        placed.append(f"{address} ({code or '?'})")
        if not code:
            unknown.append(address)
        elif code != ctx.country:
            outside.append(address)
    detail = "resolver egress " + ", ".join(placed)
    if found["ecs"]:
        detail += f"; resolver forwards your subnet {found['ecs']}"
    if outside:
        if ctx.mode == MODE_PROXY:
            return (
                WARN,
                detail + f"; system DNS exits outside {ctx.country}",
                "Apps using the HTTP proxy resolve names at the proxy and are safe; apps that bypass it leak lookups.",
            )
        if ctx.mode == MODE_TUNNEL:
            hint = "DNS is leaking around the tunnel; restart it ('us-proxy vpn stop' then 'vpn start') to reapply in-tunnel DNS."
        elif ctx.mode == MODE_GATEWAY:
            hint = "Reconnect; the gateway's resolv.conf should point at the tunnel's DNS while connected."
        else:
            hint = _mismatch_hint(ctx)
        return FAIL, detail + f"; expected {ctx.country}", hint
    if unknown:
        return WARN, detail + "; could not geolocate every resolver", "Run it again in a minute."
    return PASS, detail, ""


WEBRTC_HINT = (
    "Firefox: set media.peerconnection.enabled=false in about:config. "
    "Chrome/Edge: install Google's 'WebRTC Network Limiter' and pick 'Use my proxy server'. "
    "Or use the system tunnel ('us-proxy vpn start') instead of the proxy."
)


def check_webrtc(ctx: LeakContext) -> CheckResult:
    if ctx.mode == MODE_PROXY:
        return (
            WARN,
            "browsers send WebRTC (STUN over UDP) around an HTTP proxy and can reveal your real IP",
            WEBRTC_HINT,
        )
    if ctx.mode == MODE_TUNNEL:
        if ctx.killswitch is False:
            return (
                WARN,
                "tunnel without kill switch: WebRTC UDP may leave on the real interface if the tunnel drops",
                "Restart the tunnel without --no-killswitch.",
            )
        return PASS, "the system tunnel and its kill switch carry WebRTC UDP as well", ""
    if ctx.mode == MODE_GATEWAY:
        return PASS, "WireGuard clients send all UDP, WebRTC included, through the gateway", ""
    if ctx.mode == MODE_GATEWAY_IDLE:
        return (
            WARN,
            "the gateway VPN is disconnected, so WebRTC sees the gateway's real IP",
            _mismatch_hint(ctx),
        )
    return (
        WARN,
        "no tunnel or proxy is active, so WebRTC sees your real IP like everything else",
        WEBRTC_HINT,
    )


def leaktest_specs(ctx: LeakContext) -> List[CheckSpec]:
    budget = ctx.timeout * 2 + 1.0
    return [
        CheckSpec("ipv4_egress", "IPv4 egress", lambda: check_ipv4(ctx), budget),
        CheckSpec("ipv6_egress", "IPv6 egress", lambda: check_ipv6(ctx), ctx.timeout + 1.0),
        CheckSpec("dns_leak", "DNS leak", lambda: check_dns(ctx), DNS_LEAK_BUDGET),
        CheckSpec("webrtc", "WebRTC", lambda: check_webrtc(ctx), 1.0),
    ]


def run_leaktest(ctx: LeakContext, *, observer: Any = None) -> Dict[str, Any]:
    return build_report(run_checks(leaktest_specs(ctx), observer=observer))


def gateway_context(gateway: Any, country: Optional[str] = None) -> LeakContext:
    """Leak-test context for the Linux gateway: its own egress and resolv.conf.

    Raises :class:`ValueError` for an unknown explicit ``country``; a bad
    country in the gateway's own status falls back to ``US``.
    """
    status: Any = {}
    status_fn = getattr(gateway, "status", None)
    if callable(status_fn):
        try:
            try:
                status = status_fn(check_egress=False)
            except TypeError:
                status = status_fn()
        except Exception:
            status = {}
    if not isinstance(status, dict):
        status = {}
    if country:
        expected = geo.normalize_country(country)
    else:
        expected = _safe_country(status.get("country"))
    resolv = getattr(gateway, "resolv_conf_path", None)
    nameservers = system_nameservers(resolv) if resolv else None
    killswitch = status.get("killswitch")
    return LeakContext(
        country=expected,
        mode=MODE_GATEWAY if status.get("running") else MODE_GATEWAY_IDLE,
        killswitch=None if killswitch is None else bool(killswitch),
        nameservers=nameservers,
    )

