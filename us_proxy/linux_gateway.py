"""Linux OpenVPN + WireGuard VPN gateway for hosting FreeVPN on a home server.

Designed to run inside a Docker container with ``NET_ADMIN`` and ``/dev/net/tun``:
- Terminates a persistent WireGuard tunnel (``wg0``, ``10.66.66.1/24``) for iPhone
  or other clients so the phone connects once with Apple's signed WireGuard app.
- Routes forwarded WireGuard traffic out through whichever free OpenVPN provider
  (``vpngate``, ``vpngate-mirror``, ``riseup``, ``coopvpn``) is currently active
  on ``tun0``, with an ``iptables`` kill switch and TCP MSS clamping.
- Keeps inbound WireGuard and web UI traffic on ``eth0`` via a dedicated Linux
  policy-routing table so switching OpenVPN countries never cuts off control.

Standard library only.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import geo, qr, vpn_providers
from .vpn_backend import (
    ALL_INLINE_BLOCKS,
    EGRESS_DOWN,
    EGRESS_NOT_US,
    EGRESS_UNKNOWN,
    EGRESS_US,
    REQUIRED_INLINE_BLOCKS,
    VPNGATE_PASSWORD,
    VPNGATE_USERNAME,
    extract_inline_block,
    sanitize_ovpn_config,
)

__all__ = [
    "LinuxGatewayError",
    "LinuxVpnGateway",
    "WG_INTERFACE",
    "WG_SUBNET",
    "WG_SERVER_IP",
    "WG_CLIENT_IP",
    "WG_DEFAULT_PORT",
    "TUN_INTERFACE",
]

WG_INTERFACE = "wg0"
WG_SUBNET = "10.66.66.0/24"
WG_SERVER_IP = "10.66.66.1"
WG_CLIENT_IP = "10.66.66.2"
WG_DEFAULT_PORT = 51820
WG_MTU = 1360
TS_INTERFACE = "tailscale0"
TS_SOCKET = "/var/run/tailscale/tailscaled.sock"
TS_FWMARK = "0x80000/0x80000"
TS_DEFAULT_HOSTNAME = "freevpn-gateway"
CLIENT_INTERFACES = (WG_INTERFACE, TS_INTERFACE)
TUN_INTERFACE = "tun0"
ETH_POLICY_TABLE = "100"
CONNECT_TIMEOUT = 35.0
SPEEDTEST_URL = "https://speed.cloudflare.com/__down?bytes=1000000"

CommandRunner = Callable[..., subprocess.CompletedProcess]


class LinuxGatewayError(RuntimeError):
    """Raised when the Linux VPN gateway cannot configure networking or OpenVPN."""


def _default_runner(
    argv: Sequence[str],
    *,
    input_text: Optional[str] = None,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(argv),
        input=input_text,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _write_private(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(str(path), mode)


def _pid_alive(pid: Optional[int]) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _read_sys_net_bytes(interface: str) -> Tuple[int, int]:
    base = Path("/sys/class/net") / interface / "statistics"
    try:
        rx = int((base / "rx_bytes").read_text(encoding="utf-8").strip())
        tx = int((base / "tx_bytes").read_text(encoding="utf-8").strip())
        return (max(0, rx), max(0, tx))
    except (OSError, ValueError):
        return (0, 0)


def _server_requires_auth(server: Any) -> bool:
    username = getattr(server, "username", None)
    if username is None:
        return True
    return bool(str(username).strip())


def _preserved_directives(sanitized_cfg: str) -> List[str]:
    keep_prefixes = (
        "cipher ",
        "data-ciphers ",
        "data-ciphers-fallback ",
        "auth ",
        "tls-cipher ",
        "tls-ciphersuites ",
        "tls-version-min ",
        "remote-cert-tls ",
        "key-direction ",
        "tun-mtu ",
        "mssfix ",
        "fragment ",
        "compress",
        "comp-lzo",
        "ncp-disable",
    )
    kept: List[str] = []
    seen = set()
    in_inline = False
    for raw in sanitized_cfg.splitlines():
        line = raw.strip()
        if line.startswith("<") and line.endswith(">"):
            in_inline = not line.startswith("</")
            continue
        if in_inline or not line or line.startswith("#") or line.startswith(";"):
            continue
        lower = line.lower()
        if any(lower == p.strip() or lower.startswith(p) for p in keep_prefixes):
            if lower not in seen:
                seen.add(lower)
                kept.append(line)
    return kept


class LinuxVpnGateway:
    """Manage WireGuard, policy routing, iptables kill switch, and OpenVPN on Linux."""

    def __init__(
        self,
        *,
        data_dir: str | Path = "/data",
        wg_port: int = WG_DEFAULT_PORT,
        wg_lan_host: str = "",
        wg_public_host: str = "",
        wg_tailscale_host: str = "",
        ts_hostname: str = TS_DEFAULT_HOSTNAME,
        runner: CommandRunner = _default_runner,
        geo_lookup: Optional[Callable[..., geo.GeoInfo]] = None,
        egress_probe: Optional[Callable[[], geo.GeoInfo]] = None,
        openvpn_bin: str = "/usr/sbin/openvpn",
        killswitch: bool = True,
        resolv_conf_path: Optional[str | Path] = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.wg_dir = self.data_dir / "wg"
        self.ts_dir = self.data_dir / "tailscale"
        self.ovpn_dir = self.data_dir / "openvpn"
        self.cache_dir = self.data_dir / "cache"
        self.resolv_conf_path: Optional[Path] = (
            Path(resolv_conf_path)
            if resolv_conf_path is not None
            else (Path("/etc/resolv.conf") if runner is _default_runner else None)
        )
        self.wg_port = int(wg_port)
        self.wg_lan_host = wg_lan_host.strip()
        self.wg_public_host = wg_public_host.strip()
        self.wg_tailscale_host = wg_tailscale_host.strip()
        self.ts_hostname = (ts_hostname or TS_DEFAULT_HOSTNAME).strip()
        self._ts_proc: Optional[subprocess.Popen[Any]] = None
        self._ts_auth_url: str = ""
        self._runner = runner
        self._geo_lookup = geo_lookup or geo.get_geo
        self._egress_probe = (
            egress_probe
            if egress_probe is not None
            else (geo.trace_lookup if geo_lookup is None else None)
        )
        self.openvpn_bin = openvpn_bin
        self._op_lock = threading.RLock()
        self._lock = threading.RLock()
        self._killswitch = bool(killswitch)
        # True initially and after an explicit user disconnect() so the iPhone
        # keeps normal internet through wg0 -> eth0 when VPN is intentionally
        # turned off. Set to False once a tunnel is active so an unexpected
        # OpenVPN crash triggers the kill switch (blocks wg0 -> eth0).
        self._user_disconnected = True
        self._eth_if = "eth0"
        self._eth_ip = ""
        self._eth_gw = ""
        self._wg_ready = False
        self._state: Dict[str, Any] = {
            "running": False,
            "connecting": False,
            "disconnecting": False,
            "status_detail": "",
            "pid": None,
            "country": "US",
            "country_name": "United States",
            "provider": "",
            "provider_name": "",
            "server": "",
            "hostname": "",
            "ip": "",
            "city": "",
            "egress": EGRESS_DOWN,
            "ping_ms": None,
            "speed_mbps": None,
            "tunnel_if": "",
            "connected_at": None,
            "killswitch": self._killswitch,
            "error": None,
            "bad_servers": [],
            "index": 0,
        }
        self._load_persisted_state()

    # -- persistence ---------------------------------------------------------

    @property
    def state_file(self) -> Path:
        return self.ovpn_dir / "gateway.state"

    @property
    def profile_file(self) -> Path:
        return self.ovpn_dir / "profile.ovpn"

    @property
    def creds_file(self) -> Path:
        return self.ovpn_dir / "creds"

    @property
    def pid_file(self) -> Path:
        return self.ovpn_dir / "openvpn.pid"

    @property
    def log_file(self) -> Path:
        return self.ovpn_dir / "openvpn.log"

    def _load_persisted_state(self) -> None:
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._killswitch = bool(raw.get("killswitch", self._killswitch))
                self._state["killswitch"] = self._killswitch
                if isinstance(raw.get("bad_servers"), list):
                    self._state["bad_servers"] = list(raw["bad_servers"])
        except (OSError, ValueError):
            pass

    def _save_state(self) -> None:
        try:
            self.ovpn_dir.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(
                json.dumps(self._state, indent=2, sort_keys=True),
                encoding="utf-8",
            )
        except OSError:
            pass

    # -- bootstrap: policy routing, WireGuard, firewall ----------------------

    def bootstrap(self) -> Dict[str, Any]:
        """Initialize DNS, policy routing, WireGuard, Tailscale daemon, and firewall."""
        with self._lock:
            self.wg_dir.mkdir(parents=True, exist_ok=True)
            self.ts_dir.mkdir(parents=True, exist_ok=True)
            self.ovpn_dir.mkdir(parents=True, exist_ok=True)
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            self._configure_resolv_conf()
            self._setup_policy_routing()
            self._ensure_wireguard()
            self._ensure_tailscale()
            self._apply_firewall(vpn_running=self._is_openvpn_running())
            return self.status(check_egress=False)

    def _configure_resolv_conf(self) -> None:
        """Replace Docker's 127.0.0.11 host-leaking stub with direct public DNS.

        Tailscale's Exit Node DNS forwarder reads /etc/resolv.conf. Leaving
        127.0.0.11 causes Docker's host resolver to resolve client DNS outside
        tun0 (leaking the home ISP location). Pointing directly to 1.1.1.1 and
        9.9.9.9 lets our policy rules route DNS queries through tun0.
        """
        if self.resolv_conf_path is None:
            return
        content = (
            "# Managed by FreeVPN gateway so Tailscale Exit Node DNS routes via tun0\n"
            "nameserver 1.1.1.1\n"
            "nameserver 9.9.9.9\n"
            "options edns0\n"
        )
        try:
            self.resolv_conf_path.write_text(content, encoding="utf-8")
        except OSError:
            pass

    def _setup_policy_routing(self) -> None:
        """Keep eth0 replies and Tailscale outer sockets on eth0 when tun0 is default."""
        route_res = self._runner(["ip", "-4", "route", "show", "default"])
        for line in (route_res.stdout or "").splitlines():
            parts = line.split()
            if "via" in parts and "dev" in parts:
                gw = parts[parts.index("via") + 1]
                dev = parts[parts.index("dev") + 1]
                if dev not in (TUN_INTERFACE, WG_INTERFACE, TS_INTERFACE):
                    self._eth_gw = gw
                    self._eth_if = dev
                    break

        addr_res = self._runner(["ip", "-4", "-o", "addr", "show", "dev", self._eth_if])
        match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", addr_res.stdout or "")
        if match:
            self._eth_ip = match.group(1)

        if self._eth_gw and self._eth_if:
            self._runner(
                [
                    "ip",
                    "route",
                    "replace",
                    "default",
                    "via",
                    self._eth_gw,
                    "dev",
                    self._eth_if,
                    "table",
                    ETH_POLICY_TABLE,
                ]
            )
        # Route UDP/TCP port 53 (including Tailscale Exit Node DNS forwarder
        # sockets that carry fwmark 0x80000) via the main table so DNS follows
        # tun0 whenever OpenVPN is connected and never leaks via eth0.
        for proto, prio in (("udp", "80"), ("tcp", "81")):
            self._runner(
                ["ip", "rule", "del", "ipproto", proto, "dport", "53", "table", "main"]
            )
            self._runner(
                [
                    "ip",
                    "rule",
                    "add",
                    "ipproto",
                    proto,
                    "dport",
                    "53",
                    "table",
                    "main",
                    "priority",
                    prio,
                ]
            )
        # Keep Tailscale's own control/DERP/WireGuard sockets (fwmark 0x80000)
        # routed out eth0 so switching OpenVPN countries never drops Tailscale.
        self._runner(
            ["ip", "rule", "del", "fwmark", TS_FWMARK, "table", ETH_POLICY_TABLE]
        )
        self._runner(
            [
                "ip",
                "rule",
                "add",
                "fwmark",
                TS_FWMARK,
                "table",
                ETH_POLICY_TABLE,
                "priority",
                "90",
            ]
        )
        if self._eth_ip:
            self._runner(
                ["ip", "rule", "del", "from", self._eth_ip, "table", ETH_POLICY_TABLE]
            )
            self._runner(
                [
                    "ip",
                    "rule",
                    "add",
                    "from",
                    self._eth_ip,
                    "table",
                    ETH_POLICY_TABLE,
                    "priority",
                    "100",
                ]
            )

    def _ensure_tailscale(self) -> None:
        """Start tailscaled inside the container when installed (no-op if absent)."""
        if self._runner is not _default_runner:
            return
        ts_daemon = shutil.which("tailscaled")
        if not ts_daemon:
            return
        if self._ts_proc is not None and self._ts_proc.poll() is None:
            return
        self.ts_dir.mkdir(parents=True, exist_ok=True)
        Path(TS_SOCKET).parent.mkdir(parents=True, exist_ok=True)
        log_fp = open(self.ts_dir / "tailscaled.log", "ab")
        try:
            self._ts_proc = subprocess.Popen(
                [
                    ts_daemon,
                    f"--state={self.ts_dir / 'tailscaled.state'}",
                    f"--socket={TS_SOCKET}",
                    f"--tun={TS_INTERFACE}",
                ],
                stdin=subprocess.DEVNULL,
                stdout=log_fp,
                stderr=log_fp,
                close_fds=True,
                start_new_session=True,
            )
        finally:
            log_fp.close()

        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if Path(TS_SOCKET).exists():
                break
            time.sleep(0.2)

        # If already authenticated from persisted state, ensure exit node flags stay applied.
        st = self.tailscale_status()
        if st.get("ts_state") == "Running":
            self._runner(
                [
                    "tailscale",
                    f"--socket={TS_SOCKET}",
                    "set",
                    "--advertise-exit-node",
                    f"--hostname={self.ts_hostname}",
                    "--accept-dns=false",
                ],
                timeout=10.0,
            )

    def tailscale_status(self) -> Dict[str, Any]:
        """Return Tailscale exit-node status inside the gateway container."""
        ts_bin = "tailscale" if self._runner is not _default_runner else (shutil.which("tailscale") or "")
        if not ts_bin:
            return {
                "ok": True,
                "ts_installed": False,
                "ts_running": False,
                "ts_state": "NotInstalled",
                "ts_ip": "",
                "ts_hostname": self.ts_hostname,
                "ts_auth_url": "",
                "ts_auth_qr_svg": "",
                "ts_exit_node": False,
                "ts_peers_online": 0,
                "ts_error": None,
            }
        res = self._runner([ts_bin, f"--socket={TS_SOCKET}", "status", "--json"], timeout=8.0)
        if res.returncode != 0 or not (res.stdout or "").strip():
            return {
                "ok": True,
                "ts_installed": True,
                "ts_running": False,
                "ts_state": "Stopped",
                "ts_ip": "",
                "ts_hostname": self.ts_hostname,
                "ts_auth_url": self._ts_auth_url,
                "ts_auth_qr_svg": "",
                "ts_exit_node": False,
                "ts_peers_online": 0,
                "ts_error": (res.stderr or res.stdout or "").strip() or None,
            }
        try:
            data = json.loads(res.stdout)
        except ValueError:
            return {
                "ok": True,
                "ts_installed": True,
                "ts_running": False,
                "ts_state": "Unknown",
                "ts_ip": "",
                "ts_hostname": self.ts_hostname,
                "ts_auth_url": self._ts_auth_url,
                "ts_auth_qr_svg": "",
                "ts_exit_node": False,
                "ts_peers_online": 0,
                "ts_error": "Could not parse tailscale status JSON",
            }

        backend_state = str(data.get("BackendState") or "Unknown")
        self_node = data.get("Self") or {}
        ts_ips = self_node.get("TailscaleIPs") or []
        ts_ip = next((str(ip) for ip in ts_ips if ":" not in str(ip)), str(ts_ips[0]) if ts_ips else "")
        auth_url = str(data.get("AuthURL") or "")
        if backend_state == "Running":
            self._ts_auth_url = ""
            auth_url = ""
        elif auth_url:
            self._ts_auth_url = auth_url
        else:
            auth_url = self._ts_auth_url

        peers_map = data.get("Peer") or {}
        peers_online = sum(
            1 for p in peers_map.values() if isinstance(p, dict) and bool(p.get("Online"))
        )
        exit_node = bool(self_node.get("ExitNodeOption"))
        qr_svg = ""
        if auth_url:
            try:
                qr_svg = qr.render_svg(qr.encode(auth_url, level="L"), quiet=4)
            except qr.QrError:
                qr_svg = ""

        return {
            "ok": True,
            "ts_installed": True,
            "ts_running": backend_state == "Running",
            "ts_state": backend_state,
            "ts_ip": ts_ip,
            "ts_hostname": str(self_node.get("HostName") or self.ts_hostname),
            "ts_auth_url": auth_url,
            "ts_auth_qr_svg": qr_svg,
            "ts_exit_node": exit_node,
            "ts_peers_online": peers_online,
            "ts_error": None,
        }

    def tailscale_up(self) -> Dict[str, Any]:
        """Bring up Tailscale as an exit node (returns AuthURL if login is required)."""
        ts_bin = "tailscale" if self._runner is not _default_runner else (shutil.which("tailscale") or "")
        if not ts_bin:
            return {"ok": False, "error": "Tailscale is not installed in this container."}
        if self._runner is _default_runner:
            self._ensure_tailscale()
        cmd = [
            ts_bin,
            f"--socket={TS_SOCKET}",
            "up",
            f"--hostname={self.ts_hostname}",
            "--advertise-exit-node",
            "--netfilter-mode=off",
            "--accept-dns=false",
            "--timeout=6s",
        ]
        res = self._runner(cmd, timeout=12.0)
        combined = f"{res.stdout or ''}\n{res.stderr or ''}"
        match = re.search(r"https://login\.tailscale\.com/\S+", combined)
        if match:
            self._ts_auth_url = match.group(0).rstrip(".,)")
        st = self.tailscale_status()
        if not st.get("ts_running") and not st.get("ts_auth_url") and res.returncode != 0:
            st["ts_error"] = (res.stderr or res.stdout or "tailscale up failed").strip()
        return st

    def tailscale_logout(self) -> Dict[str, Any]:
        """Log out of Tailscale inside the gateway container."""
        ts_bin = "tailscale" if self._runner is not _default_runner else (shutil.which("tailscale") or "")
        if not ts_bin:
            return {"ok": False, "error": "Tailscale is not installed."}
        self._runner([ts_bin, f"--socket={TS_SOCKET}", "logout"], timeout=10.0)
        self._ts_auth_url = ""
        return self.tailscale_status()

    def _ensure_wg_keys(self) -> Dict[str, str]:
        self.wg_dir.mkdir(parents=True, exist_ok=True)
        files = {
            "server_priv": self.wg_dir / "server_private.key",
            "server_pub": self.wg_dir / "server_public.key",
            "client_priv": self.wg_dir / "client_private.key",
            "client_pub": self.wg_dir / "client_public.key",
            "psk": self.wg_dir / "preshared.key",
        }
        if not all(p.exists() for p in files.values()):
            s_priv = self._gen_wg_key()
            s_pub = self._derive_wg_pub(s_priv)
            c_priv = self._gen_wg_key()
            c_pub = self._derive_wg_pub(c_priv)
            psk = self._gen_wg_psk()
            _write_private(files["server_priv"], s_priv + "\n")
            _write_private(files["server_pub"], s_pub + "\n")
            _write_private(files["client_priv"], c_priv + "\n")
            _write_private(files["client_pub"], c_pub + "\n")
            _write_private(files["psk"], psk + "\n")
        return {k: p.read_text(encoding="utf-8").strip() for k, p in files.items()}

    def _gen_wg_key(self) -> str:
        res = self._runner(["wg", "genkey"])
        key = (res.stdout or "").strip()
        if res.returncode != 0 or not key:
            raise LinuxGatewayError(f"wg genkey failed: {(res.stderr or '').strip()}")
        return key

    def _derive_wg_pub(self, private_key: str) -> str:
        res = self._runner(["wg", "pubkey"], input_text=private_key + "\n")
        pub = (res.stdout or "").strip()
        if res.returncode != 0 or not pub:
            raise LinuxGatewayError(f"wg pubkey failed: {(res.stderr or '').strip()}")
        return pub

    def _gen_wg_psk(self) -> str:
        res = self._runner(["wg", "genpsk"])
        psk = (res.stdout or "").strip()
        if res.returncode != 0 or not psk:
            raise LinuxGatewayError(f"wg genpsk failed: {(res.stderr or '').strip()}")
        return psk

    def _ensure_wireguard(self) -> None:
        keys = self._ensure_wg_keys()
        wg_conf = self.wg_dir / f"{WG_INTERFACE}.conf"
        conf_text = (
            "[Interface]\n"
            f"PrivateKey = {keys['server_priv']}\n"
            f"ListenPort = {self.wg_port}\n\n"
            "[Peer]\n"
            f"PublicKey = {keys['client_pub']}\n"
            f"AllowedIPs = {WG_CLIENT_IP}/32\n"
        )
        _write_private(wg_conf, conf_text)

        self._runner(["ip", "link", "del", WG_INTERFACE])
        add = self._runner(["ip", "link", "add", WG_INTERFACE, "type", "wireguard"])
        if add.returncode != 0:
            raise LinuxGatewayError(
                f"Could not create {WG_INTERFACE}: {(add.stderr or add.stdout or '').strip()}"
            )
        setconf = self._runner(["wg", "setconf", WG_INTERFACE, str(wg_conf)])
        if setconf.returncode != 0:
            raise LinuxGatewayError(
                f"Could not configure {WG_INTERFACE}: {(setconf.stderr or setconf.stdout or '').strip()}"
            )
        self._runner(["ip", "addr", "replace", f"{WG_SERVER_IP}/24", "dev", WG_INTERFACE])
        self._runner(["ip", "link", "set", "mtu", str(WG_MTU), "up", "dev", WG_INTERFACE])
        self._wg_ready = True

    def _apply_firewall(self, *, vpn_running: bool) -> None:
        """Apply NAT, TCP MSS clamping, and kill switch for wg0 and tailscale0."""
        # Always drop unknown forwarded traffic by default.
        self._runner(["iptables", "-P", "FORWARD", "DROP"])
        self._runner(["iptables", "-F", "FORWARD"])
        self._runner(["iptables", "-t", "nat", "-F", "POSTROUTING"])
        self._runner(["iptables", "-t", "mangle", "-F", "FORWARD"])

        # Clamp TCP MSS so double-encapsulated WireGuard/Tailscale -> OpenVPN never stalls.
        self._runner(
            [
                "iptables",
                "-t",
                "mangle",
                "-A",
                "FORWARD",
                "-p",
                "tcp",
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-j",
                "TCPMSS",
                "--clamp-mss-to-pmtu",
            ]
        )

        # Forward wg0 & tailscale0 <-> tun0 and NAT out tun0.
        for client_if in CLIENT_INTERFACES:
            self._runner(
                [
                    "iptables",
                    "-A",
                    "FORWARD",
                    "-i",
                    client_if,
                    "-o",
                    TUN_INTERFACE,
                    "-j",
                    "ACCEPT",
                ]
            )
            self._runner(
                [
                    "iptables",
                    "-A",
                    "FORWARD",
                    "-i",
                    TUN_INTERFACE,
                    "-o",
                    client_if,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "RELATED,ESTABLISHED",
                    "-j",
                    "ACCEPT",
                ]
            )
        self._runner(
            [
                "iptables",
                "-t",
                "nat",
                "-A",
                "POSTROUTING",
                "-o",
                TUN_INTERFACE,
                "-j",
                "MASQUERADE",
            ]
        )

        # Block IPv6 forwarding from clients (OpenVPN relays are IPv4-only).
        # Returning icmp6-adm-prohibited makes iOS Happy Eyeballs fall back to
        # IPv4 over tun0 immediately instead of stalling on IPv6 timeouts.
        self._runner(["ip6tables", "-P", "FORWARD", "DROP"])
        self._runner(["ip6tables", "-F", "FORWARD"])
        for client_if in CLIENT_INTERFACES:
            self._runner(
                [
                    "ip6tables",
                    "-A",
                    "FORWARD",
                    "-i",
                    client_if,
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "icmp6-adm-prohibited",
                ]
            )

        # Allow client -> eth0 passthrough when VPN is intentionally disconnected
        # OR when the kill switch is disabled. Only block client -> eth0 when the
        # kill switch is armed AND OpenVPN is connecting/switching or crashed
        # unexpectedly.
        if not vpn_running and (not self._killswitch or self._user_disconnected):
            for client_if in CLIENT_INTERFACES:
                self._runner(
                    [
                        "iptables",
                        "-A",
                        "FORWARD",
                        "-i",
                        client_if,
                        "-o",
                        self._eth_if,
                        "-j",
                        "ACCEPT",
                    ]
                )
                self._runner(
                    [
                        "iptables",
                        "-A",
                        "FORWARD",
                        "-i",
                        self._eth_if,
                        "-o",
                        client_if,
                        "-m",
                        "conntrack",
                        "--ctstate",
                        "RELATED,ESTABLISHED",
                        "-j",
                        "ACCEPT",
                    ]
                )
            self._runner(
                [
                    "iptables",
                    "-t",
                    "nat",
                    "-A",
                    "POSTROUTING",
                    "-o",
                    self._eth_if,
                    "-j",
                    "MASQUERADE",
                ]
            )

    def render_client_config(
        self,
        *,
        endpoint_host: Optional[str] = None,
        dns: str = "1.1.1.1",
    ) -> Dict[str, Any]:
        """Return iPhone WireGuard .conf text, endpoint presets, and an SVG QR code."""
        with self._lock:
            keys = self._ensure_wg_keys()
            host = (endpoint_host or "").strip()
            if not host:
                # Default to LAN IP on home Wi-Fi (Tailscale IPs cannot be used
                # as WireGuard endpoints on iOS because iOS allows only one VPN).
                host = self.wg_lan_host or self.wg_public_host or "127.0.0.1"
            if ":" in host and not host.startswith("["):
                endpoint = host
            else:
                endpoint = f"{host}:{self.wg_port}"

            # Compact IPv4 WireGuard config so it fits cleanly in QR version <= 10 (L)
            # and avoids iOS IPv6 stalls on an IPv4-only server tunnel.
            config_text = (
                "[Interface]\n"
                f"PrivateKey={keys['client_priv']}\n"
                f"Address={WG_CLIENT_IP}/32\n"
                f"DNS={dns}\n"
                f"MTU={WG_MTU}\n"
                "[Peer]\n"
                f"PublicKey={keys['server_pub']}\n"
                f"Endpoint={endpoint}\n"
                "AllowedIPs=0.0.0.0/0\n"
                "PersistentKeepalive=25\n"
            )
            try:
                matrix = qr.encode(config_text, level="L")
                svg = qr.render_svg(matrix, quiet=4)
            except qr.QrError:
                svg = ""

            presets: List[Dict[str, str]] = []
            if self.wg_lan_host:
                presets.append(
                    {
                        "id": "lan",
                        "label": "Home Wi-Fi (LAN)",
                        "host": self.wg_lan_host,
                        "endpoint": f"{self.wg_lan_host}:{self.wg_port}",
                    }
                )
            if self.wg_public_host:
                presets.append(
                    {
                        "id": "public",
                        "label": "Public IP (Port-Forward)",
                        "host": self.wg_public_host,
                        "endpoint": f"{self.wg_public_host}:{self.wg_port}",
                    }
                )

            return {
                "ok": True,
                "endpoint": endpoint,
                "wg_port": self.wg_port,
                "server_ip": WG_SERVER_IP,
                "client_ip": WG_CLIENT_IP,
                "presets": presets,
                "config": config_text,
                "qr_svg": svg,
            }

    def wireguard_stats(self) -> Dict[str, Any]:
        """Inspect wg0 peer handshake and transfer counters."""
        res = self._runner(["wg", "show", WG_INTERFACE, "dump"])
        if res.returncode != 0:
            return {
                "wg_ready": self._wg_ready,
                "wg_peer_connected": False,
                "wg_last_handshake": 0,
                "wg_rx_bytes": 0,
                "wg_tx_bytes": 0,
            }
        lines = [ln for ln in (res.stdout or "").splitlines() if ln.strip()]
        if len(lines) < 2:
            return {
                "wg_ready": True,
                "wg_peer_connected": False,
                "wg_last_handshake": 0,
                "wg_rx_bytes": 0,
                "wg_tx_bytes": 0,
            }
        fields = lines[1].split("\t")
        try:
            handshake = int(fields[4]) if len(fields) > 4 else 0
            rx = int(fields[5]) if len(fields) > 5 else 0
            tx = int(fields[6]) if len(fields) > 6 else 0
        except ValueError:
            handshake, rx, tx = 0, 0, 0
        connected = handshake > 0 and (time.time() - handshake) < 180
        return {
            "wg_ready": True,
            "wg_peer_connected": connected,
            "wg_last_handshake": handshake,
            "wg_rx_bytes": rx,
            "wg_tx_bytes": tx,
        }

    # -- discovery -----------------------------------------------------------

    def list_providers(self) -> Dict[str, Any]:
        servers, errors = vpn_providers.fetch_all_servers()
        by_prov: Dict[str, List[vpn_providers.VpnServer]] = {}
        for s in servers:
            by_prov.setdefault(s.provider, []).append(s)
        items = []
        for prov in vpn_providers.list_providers():
            pid = prov["id"] if isinstance(prov, dict) else prov.id
            pname = prov["name"] if isinstance(prov, dict) else prov.name
            pdesc = prov.get("description", "") if isinstance(prov, dict) else prov.description
            preq = bool(prov.get("requires_auth", False) if isinstance(prov, dict) else prov.requires_auth)
            group = by_prov.get(pid, [])
            countries = {s.country_code.upper() for s in group if s.country_code}
            items.append(
                {
                    "id": pid,
                    "name": pname,
                    "description": pdesc,
                    "requires_auth": preq,
                    "available": pid not in errors,
                    "server_count": len(group),
                    "country_count": len(countries),
                    "error": errors.get(pid),
                }
            )
        return {"ok": True, "providers": items}

    def list_countries(self, *, provider: Optional[str] = None) -> Dict[str, Any]:
        prov = provider if provider and provider != "all" else None
        countries, errors = vpn_providers.list_all_countries(provider=prov)
        return {
            "ok": True,
            "countries": countries,
            "provider_errors": errors,
        }

    def list_servers(
        self,
        *,
        country: str = "US",
        provider: Optional[str] = None,
        limit: int = 25,
    ) -> Dict[str, Any]:
        target = geo.normalize_country(country)
        prov = provider if provider and provider != "all" else None
        servers, errors = vpn_providers.fetch_all_servers(
            country=target, provider=prov, limit=max(1, int(limit))
        )
        items = [s.to_dict() for s in servers[: max(1, int(limit))]]
        return {
            "ok": True,
            "country": target,
            "country_name": geo.country_name(target),
            "servers": items,
            "provider_errors": errors,
        }

    # -- OpenVPN lifecycle ---------------------------------------------------

    def _read_pid(self) -> Optional[int]:
        try:
            text = self.pid_file.read_text(encoding="utf-8").strip()
            pid = int(text.split()[0])
            return pid if pid > 0 else None
        except (OSError, ValueError, IndexError):
            return None

    def _is_openvpn_running(self) -> bool:
        pid = self._read_pid()
        return _pid_alive(pid)

    def _is_tun_up(self) -> bool:
        res = self._runner(["ip", "link", "show", TUN_INTERFACE])
        return res.returncode == 0

    def _tail_log(self, count: int = 10) -> str:
        try:
            lines = [
                ln
                for ln in self.log_file.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip()
            ]
            return "\n".join(lines[-count:])
        except OSError:
            return ""

    def _build_profile(self, servers: Sequence[vpn_providers.VpnServer]) -> Tuple[vpn_providers.VpnServer, bool]:
        usable_primary: Optional[vpn_providers.VpnServer] = None
        blocks: Dict[str, str] = {}
        primary_cfg = ""
        remotes: List[Tuple[str, int, str]] = []

        for srv in servers:
            if usable_primary is not None:
                if not usable_primary.mergeable or srv.provider != usable_primary.provider:
                    continue
            try:
                raw_cfg = srv.resolve_config()
            except Exception:
                continue
            if not raw_cfg or not raw_cfg.strip():
                continue
            if any(not extract_inline_block(raw_cfg, tag) for tag in REQUIRED_INLINE_BLOCKS):
                continue
            sanitized = sanitize_ovpn_config(raw_cfg)
            if usable_primary is None:
                usable_primary = srv
                primary_cfg = sanitized
                for tag in ALL_INLINE_BLOCKS:
                    blocks[tag] = extract_inline_block(sanitized, tag)
                remotes.append((srv.ip or srv.hostname, int(srv.port), srv.proto or "udp"))
                continue
            if all(blocks[tag] == extract_inline_block(sanitized, tag) for tag in ALL_INLINE_BLOCKS):
                remotes.append((srv.ip or srv.hostname, int(srv.port), srv.proto or "udp"))
            if len(remotes) >= 4:
                break

        if usable_primary is None:
            raise LinuxGatewayError("No usable OpenVPN server configuration found for that region.")

        requires_auth = _server_requires_auth(usable_primary)
        lines: List[str] = [
            f"# FreeVPN Linux gateway profile ({usable_primary.provider_name})",
            "",
        ]
        for tag in ALL_INLINE_BLOCKS:
            if blocks.get(tag):
                lines.append(blocks[tag])
                lines.append("")
        for host, port, proto in remotes:
            lines.append(f"remote {host} {port} {proto}")

        if requires_auth and usable_primary.provider in ("vpngate", "vpngate-mirror"):
            lines.extend(
                [
                    "client",
                    f"dev {TUN_INTERFACE}",
                    "dev-type tun",
                    "tun-mtu 1400",
                    "mssfix 1360",
                    "nobind",
                    "persist-tun",
                    "resolv-retry infinite",
                    "ping 5",
                    "ping-restart 20",
                    "data-ciphers AES-128-CBC",
                    "data-ciphers-fallback AES-128-CBC",
                    "auth SHA1",
                    "cipher AES-128-CBC",
                ]
            )
        else:
            lines.extend(
                [
                    "client",
                    f"dev {TUN_INTERFACE}",
                    "dev-type tun",
                    "mssfix 1360",
                    "nobind",
                    "persist-tun",
                    "resolv-retry infinite",
                    "ping 5",
                    "ping-restart 20",
                ]
            )
            lines.extend(_preserved_directives(primary_cfg))

        lines.extend(
            [
                'pull-filter ignore "dhcp-option DNS"',
                "auth-retry nointeract",
                "connect-timeout 10",
                "connect-retry-max 1",
                "verb 3",
                "",
            ]
        )
        _write_private(self.profile_file, "\n".join(lines), 0o600)
        if requires_auth:
            username = str(usable_primary.username or VPNGATE_USERNAME)
            password = str(usable_primary.password or VPNGATE_PASSWORD)
            _write_private(self.creds_file, f"{username}\n{password}\n", 0o600)
        return usable_primary, requires_auth

    def _stop_openvpn_process(self) -> None:
        pid = self._read_pid()
        if pid and _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and _pid_alive(pid):
                time.sleep(0.1)
            if _pid_alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        try:
            self.pid_file.unlink()
        except OSError:
            pass

    def _probe_egress(self) -> Optional[geo.GeoInfo]:
        if self._egress_probe is not None:
            try:
                return self._egress_probe()
            except Exception:
                pass
        try:
            return self._geo_lookup(use_cache=False)
        except Exception:
            return None

    def connect(
        self,
        *,
        country: str = "US",
        provider: Optional[str] = None,
        server_id: Optional[str] = None,
        killswitch: Optional[bool] = None,
        index: int = 0,
        timeout: float = CONNECT_TIMEOUT,
    ) -> Dict[str, Any]:
        target = geo.normalize_country(country)
        with self._op_lock:
            with self._lock:
                if killswitch is not None:
                    self._killswitch = bool(killswitch)
                was_running = self._is_openvpn_running()
                self._state["running"] = False
                self._state["connecting"] = True
                self._state["disconnecting"] = False
                self._state["status_detail"] = f"Fetching {geo.country_name(target)} servers..."
                self._state["error"] = None
                self._state["country"] = target
                self._state["country_name"] = geo.country_name(target)
                self._state["killswitch"] = self._killswitch
                self._stop_openvpn_process()
                self._user_disconnected = not was_running
                self._apply_firewall(vpn_running=False)
                bad = set(self._state.get("bad_servers") or [])

            prov = provider if provider and provider != "all" else None
            servers, _errors = vpn_providers.fetch_all_servers(
                country=target, provider=prov
            )
            if not servers:
                with self._lock:
                    self._state["connecting"] = False
                    self._state["status_detail"] = ""
                    self._state["running"] = False
                    self._state["error"] = f"No servers available for {target}."
                    self._save_state()
                return self.status(check_egress=False)

            if server_id:
                matched = [s for s in servers if s.id == server_id]
                if not matched:
                    with self._lock:
                        self._state["connecting"] = False
                        self._state["status_detail"] = ""
                        self._state["running"] = False
                        self._state["error"] = f"Server {server_id} not found for {target}."
                        self._save_state()
                    return self.status(check_egress=False)
                candidate_batches = [matched]
            else:
                ordered = [s for s in servers if (s.ip or s.hostname) not in bad] + [
                    s for s in servers if (s.ip or s.hostname) in bad
                ]
                start_idx = max(0, int(index)) % len(ordered)
                rotated = ordered[start_idx:] + ordered[:start_idx]
                max_attempts = min(3, len(rotated))
                candidate_batches = [rotated[i:] for i in range(max_attempts)]

            per_attempt_timeout = (
                max(5.0, float(timeout))
                if len(candidate_batches) == 1
                else max(5.0, min(18.0, float(timeout)))
            )
            last_error = f"Could not connect to {target}."

            for attempt_idx, batch in enumerate(candidate_batches, start=1):
                try:
                    primary, requires_auth = self._build_profile(batch)
                except LinuxGatewayError as exc:
                    last_error = str(exc)
                    continue

                with self._lock:
                    self._state["status_detail"] = (
                        f"Connecting to {primary.provider_name} "
                        f"({attempt_idx}/{len(candidate_batches)})..."
                    )

                try:
                    self.log_file.write_text("", encoding="utf-8")
                except OSError:
                    pass

                cmd = [
                    self.openvpn_bin,
                    "--daemon",
                    "freevpn-gw",
                    "--script-security",
                    "1",
                    "--writepid",
                    str(self.pid_file),
                    "--log-append",
                    str(self.log_file),
                    "--config",
                    str(self.profile_file),
                ]
                if requires_auth:
                    cmd.extend(["--auth-user-pass", str(self.creds_file)])
                    cmd.extend(["--data-ciphers-fallback", "AES-128-CBC"])

                res = self._runner(cmd, timeout=15.0)
                if res.returncode != 0:
                    detail = (res.stderr or res.stdout or self._tail_log(5)).strip()
                    last_error = detail or f"OpenVPN exited with code {res.returncode}"
                    self._stop_openvpn_process()
                    continue

                deadline = time.monotonic() + per_attempt_timeout
                pid: Optional[int] = None
                tun_up = False
                egress_info: Optional[geo.GeoInfo] = None

                while time.monotonic() < deadline:
                    if pid is None:
                        pid = self._read_pid()
                    elif not _pid_alive(pid):
                        break
                    if not tun_up:
                        link = self._runner(["ip", "link", "show", TUN_INTERFACE])
                        if link.returncode == 0:
                            tun_up = True
                    if tun_up:
                        info = self._probe_egress()
                        if info is not None:
                            egress_info = info
                            if info.country_code.upper() == target:
                                break
                    time.sleep(0.5)

                if pid and _pid_alive(pid) and tun_up and egress_info and egress_info.country_code.upper() == target:
                    with self._lock:
                        self._user_disconnected = False
                        self._apply_firewall(vpn_running=True)
                        self._state.update(
                            {
                                "running": True,
                                "connecting": False,
                                "status_detail": "",
                                "pid": pid,
                                "country": target,
                                "country_name": geo.country_name(target),
                                "provider": primary.provider,
                                "provider_name": primary.provider_name,
                                "server": primary.ip or primary.hostname,
                                "hostname": primary.hostname or primary.ip,
                                "ip": egress_info.ip,
                                "city": egress_info.city,
                                "egress": EGRESS_US,
                                "ping_ms": getattr(primary, "ping_ms", None) or getattr(primary, "ping", None),
                                "speed_mbps": primary.speed_mbps,
                                "tunnel_if": TUN_INTERFACE,
                                "connected_at": time.time(),
                                "killswitch": self._killswitch,
                                "error": None,
                                "index": int(index) + (attempt_idx - 1),
                            }
                        )
                        self._save_state()
                    return self.status(check_egress=False)

                self._stop_openvpn_process()
                srv_ip = primary.ip or primary.hostname
                with self._lock:
                    bad_list = list(self._state.get("bad_servers") or [])
                    if srv_ip and srv_ip not in bad_list:
                        bad_list.append(srv_ip)
                    self._state["bad_servers"] = bad_list[-20:]
                if not tun_up:
                    tail = self._tail_log(3)
                    last_error = tail or f"Could not connect via {primary.hostname or primary.ip}"
                else:
                    observed = (
                        f"{egress_info.ip} ({egress_info.country_code})"
                        if egress_info is not None
                        else "unknown"
                    )
                    last_error = f"Egress was {observed}, expected {target}. Try another server."

            with self._lock:
                self._state.update(
                    {
                        "running": False,
                        "connecting": False,
                        "status_detail": "",
                        "pid": None,
                        "tunnel_if": "",
                        "egress": EGRESS_DOWN,
                        "error": last_error,
                    }
                )
                self._apply_firewall(vpn_running=False)
                self._save_state()
            return self.status(check_egress=False)

    def disconnect(self) -> Dict[str, Any]:
        with self._op_lock:
            with self._lock:
                self._user_disconnected = True
                self._state["disconnecting"] = True
                self._state["running"] = False
                self._state["status_detail"] = "Stopping VPN tunnel..."
                self._stop_openvpn_process()
                self._apply_firewall(vpn_running=False)
                self._state.update(
                    {
                        "running": False,
                        "connecting": False,
                        "disconnecting": False,
                        "status_detail": "",
                        "pid": None,
                        "tunnel_if": "",
                        "ip": "",
                        "city": "",
                        "egress": EGRESS_DOWN,
                        "connected_at": None,
                        "error": None,
                    }
                )
                self._save_state()
            return self.status(check_egress=False)

    def disconnect_async(self, *, delay: float = 0.25) -> Dict[str, Any]:
        """Return clean disconnecting status immediately, then stop OpenVPN.

        When the user taps Disconnect from their iPhone while routing through
        tun0 -> Cloudflare Tunnel -> this gateway, tearing down tun0 before
        flushing the HTTP 200 response severs the response TCP socket and
        triggers a spurious network error in Safari. Delaying the OpenVPN
        teardown by ~250ms lets the HTTP response arrive cleanly first.
        """
        with self._lock:
            self._user_disconnected = True
            self._apply_firewall(vpn_running=False)
            self._state.update(
                {
                    "running": False,
                    "connecting": False,
                    "disconnecting": True,
                    "status_detail": "Stopping VPN tunnel...",
                    "ip": "",
                    "city": "",
                    "egress": EGRESS_DOWN,
                    "connected_at": None,
                    "error": None,
                }
            )
            snapshot = self.status(check_egress=False)

        def _worker() -> None:
            if delay > 0:
                time.sleep(delay)
            self.disconnect()

        threading.Thread(target=_worker, name="freevpn-disconnect", daemon=True).start()
        return snapshot

    def rotate(
        self,
        *,
        country: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            target = country or self._state.get("country") or "US"
            prov = provider if provider is not None else (self._state.get("provider") or None)
            next_index = int(self._state.get("index", 0)) + 1
        return self.connect(country=target, provider=prov, index=next_index)

    def set_killswitch(self, enabled: bool) -> Dict[str, Any]:
        with self._lock:
            self._killswitch = bool(enabled)
            self._state["killswitch"] = self._killswitch
            self._apply_firewall(vpn_running=self._is_openvpn_running())
            self._save_state()
            return self.status(check_egress=False)

    def speedtest(self, timeout: float = 15.0) -> Dict[str, Any]:
        info = self._probe_egress()
        t0 = time.monotonic()
        try:
            req = urllib.request.Request(
                SPEEDTEST_URL, headers={"User-Agent": "us-proxy-gateway/2.4"}
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                t_first = time.monotonic()
                data = resp.read()
                t_end = time.monotonic()
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return {"ok": False, "error": f"Speed test failed: {exc}"}

        elapsed = max(0.001, t_end - t_first)
        mbps = round((len(data) * 8.0) / (elapsed * 1_000_000.0), 2)
        latency_ms = round((t_first - t0) * 1000.0, 1)
        return {
            "ok": True,
            "download_mbps": mbps,
            "latency_ms": latency_ms,
            "bytes": len(data),
            "ip": info.ip if info else self._state.get("ip", ""),
            "country_code": info.country_code if info else self._state.get("country", ""),
        }

    def status(self, *, check_egress: bool = False) -> Dict[str, Any]:
        with self._lock:
            connecting = bool(self._state.get("connecting"))
            disconnecting = bool(self._state.get("disconnecting"))
            proc_alive = self._is_openvpn_running()
            tun_up = self._is_tun_up() if proc_alive else False
            verified_running = bool(self._state.get("running"))

            # Only report running when OpenVPN is alive, tun0 actually exists,
            # egress was verified, and no connect/disconnect transition is active.
            alive = bool(
                verified_running
                and proc_alive
                and tun_up
                and not connecting
                and not disconnecting
            )
            if verified_running and not connecting and not disconnecting and not alive:
                self._state.update(
                    {
                        "running": False,
                        "pid": None,
                        "tunnel_if": "",
                        "egress": EGRESS_DOWN,
                        "connected_at": None,
                    }
                )
                self._apply_firewall(vpn_running=False)
                self._save_state()

            if alive and check_egress:
                info = self._probe_egress()
                if info is not None:
                    self._state["ip"] = info.ip
                    self._state["city"] = info.city

            bytes_in, bytes_out = (
                _read_sys_net_bytes(TUN_INTERFACE) if alive else (0, 0)
            )
            wg = self.wireguard_stats()
            ts = self.tailscale_status()
            return {
                "ok": True,
                "running": alive,
                "connecting": connecting,
                "disconnecting": disconnecting,
                "status_detail": self._state.get("status_detail", ""),
                "pid": self._read_pid() if alive else None,
                "country": self._state.get("country", "US"),
                "country_name": self._state.get("country_name", "United States"),
                "provider": self._state.get("provider", ""),
                "provider_name": self._state.get("provider_name", ""),
                "server": self._state.get("server", ""),
                "hostname": self._state.get("hostname", ""),
                "ip": self._state.get("ip", "") if alive else "",
                "city": self._state.get("city", "") if alive else "",
                "egress": self._state.get("egress", EGRESS_DOWN) if alive else EGRESS_DOWN,
                "ping_ms": self._state.get("ping_ms"),
                "speed_mbps": self._state.get("speed_mbps"),
                "tunnel_if": TUN_INTERFACE if alive else "",
                "bytes_in": bytes_in,
                "bytes_out": bytes_out,
                "connected_at": self._state.get("connected_at") if alive else None,
                "killswitch": self._killswitch,
                "error": self._state.get("error"),
                **wg,
                "ts_installed": ts.get("ts_installed", False),
                "ts_running": ts.get("ts_running", False),
                "ts_state": ts.get("ts_state", ""),
                "ts_ip": ts.get("ts_ip", ""),
                "ts_hostname": ts.get("ts_hostname", self.ts_hostname),
                "ts_exit_node": ts.get("ts_exit_node", False),
            }
