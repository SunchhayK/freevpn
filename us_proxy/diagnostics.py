"""Environment health checks behind ``us-proxy doctor`` and ``/api/diagnostics``.

Standard library only. Every check returns a ``(status, detail, hint)`` triple
and runs on its own daemon thread with a deadline, so a hung resolver or a
stuck ``sudo -n`` can neither raise into the caller nor stall the report. The
report shape is a contract shared with the macOS app and the phone PWA::

    {"ok": bool, "checks": [{"id", "label", "status", "detail", "hint"}]}

``status`` is ``pass``, ``warn`` or ``fail``; ``ok`` is ``False`` only when a
check failed. :func:`exit_code` maps the worst status onto ``0``/``1``/``2``.
"""

from __future__ import annotations

import email.utils
import http.client
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

__all__ = [
    "PASS",
    "WARN",
    "FAIL",
    "CheckSpec",
    "make_check",
    "run_checks",
    "build_report",
    "exit_code",
    "format_report",
    "doctor_specs",
    "run_doctor",
    "NETWORK_CHECK_IDS",
    "run_host_diagnostics",
    "gateway_specs",
    "run_gateway_diagnostics",
]

PASS = "pass"
WARN = "warn"
FAIL = "fail"
STATUSES = (PASS, WARN, FAIL)
_RANK = {PASS: 0, WARN: 1, FAIL: 2}

DEFAULT_TIMEOUT = 5.0
NETWORK_TIMEOUT = 6.0
MIN_PYTHON = (3, 11)

DNS_PROBE_HOST = "one.one.one.one"
#: Cloudflare's resolver, by address literal so the probe needs no DNS itself.
HTTPS_PROBE_HOST = "1.1.1.1"
HTTPS_PROBE_PATH = "/cdn-cgi/trace"
IPV6_PROBE_HOST = "2606:4700:4700::1111"
CLOCK_WARN_SECONDS = 30.0
CLOCK_FAIL_SECONDS = 300.0
VERSION_MAX_CHARS = 100

CheckResult = Tuple[str, str, str]


@dataclass(frozen=True)
class CheckSpec:
    """One named check: ``func`` returns ``(status, detail, hint)``."""

    id: str
    label: str
    func: Callable[[], CheckResult]
    timeout: float = DEFAULT_TIMEOUT
    #: Status reported when ``func`` overruns ``timeout``.
    timeout_status: str = WARN
    timeout_hint: str = ""


def make_check(
    check_id: str, label: str, status: str, detail: str = "", hint: str = ""
) -> Dict[str, str]:
    """Build one check dict in the shared shape, coercing an unknown status to fail."""
    return {
        "id": str(check_id),
        "label": str(label),
        "status": status if status in STATUSES else FAIL,
        "detail": str(detail or ""),
        "hint": str(hint or ""),
    }


def _coerce(spec: CheckSpec, raw: Any) -> Dict[str, str]:
    if isinstance(raw, dict):
        return make_check(
            spec.id, spec.label, raw.get("status", FAIL), raw.get("detail", ""), raw.get("hint", "")
        )
    try:
        status, detail, hint = raw
    except (TypeError, ValueError):
        return make_check(spec.id, spec.label, WARN, f"check returned {raw!r}")
    return make_check(spec.id, spec.label, status, detail, hint)


def run_checks(
    specs: Sequence[CheckSpec],
    *,
    observer: Optional[Callable[[str, float, str], None]] = None,
) -> List[Dict[str, str]]:
    """Run every spec concurrently; results keep ``specs`` order and never raise.

    Daemon threads mean an overrun check is abandoned rather than joined, so
    the process can still exit. ``observer(id, seconds, status)`` sees each
    finished check (the metrics route uses it for a duration histogram).
    """
    slots: List[Any] = [None] * len(specs)
    durations: List[float] = [0.0] * len(specs)

    def _worker(index: int, spec: CheckSpec) -> None:
        started = time.monotonic()
        try:
            slots[index] = ("ok", spec.func())
        except Exception as exc:  # a check bug must never break the report
            slots[index] = ("error", exc)
        durations[index] = time.monotonic() - started

    threads = []
    started = time.monotonic()
    for index, spec in enumerate(specs):
        thread = threading.Thread(
            target=_worker, args=(index, spec), name=f"diag-{spec.id}", daemon=True
        )
        thread.start()
        threads.append(thread)

    results: List[Dict[str, str]] = []
    for index, (spec, thread) in enumerate(zip(specs, threads)):
        thread.join(max(0.0, started + spec.timeout - time.monotonic()))
        outcome = slots[index]
        if thread.is_alive() or outcome is None:
            check = make_check(
                spec.id,
                spec.label,
                spec.timeout_status,
                f"timed out after {spec.timeout:g}s",
                spec.timeout_hint,
            )
            durations[index] = spec.timeout
        elif outcome[0] == "error":
            exc = outcome[1]
            check = make_check(
                spec.id, spec.label, WARN, f"check crashed: {type(exc).__name__}: {exc}"
            )
        else:
            check = _coerce(spec, outcome[1])
        if observer is not None:
            try:
                observer(spec.id, durations[index], check["status"])
            except Exception:
                pass
        results.append(check)
    return results


def worst_status(checks: Iterable[Dict[str, Any]]) -> str:
    worst = PASS
    for check in checks:
        status = check.get("status", FAIL)
        if _RANK.get(status, 2) > _RANK[worst]:
            worst = status if status in _RANK else FAIL
    return worst


def build_report(checks: Sequence[Dict[str, str]]) -> Dict[str, Any]:
    """Wrap checks in the shared ``{"ok", "checks"}`` envelope."""
    return {"ok": worst_status(checks) != FAIL, "checks": list(checks)}


def exit_code(report: Dict[str, Any]) -> int:
    """``0`` all passed, ``1`` something warned, ``2`` something failed."""
    return _RANK[worst_status(report.get("checks") or [])]


def format_report(report: Dict[str, Any], title: str = "us-proxy doctor") -> str:
    """Human-readable report: one line per check, hints indented underneath."""
    checks = report.get("checks") or []
    width = max([len(c.get("label", "")) for c in checks] + [10])
    lines = [title, "=" * len(title)]
    for check in checks:
        status = check.get("status", FAIL).upper()
        lines.append(f"[{status:<4}] {check.get('label', ''):<{width}}  {check.get('detail', '')}")
        if check.get("status") != PASS and check.get("hint"):
            lines.append(f"{'':7} {'':<{width}}  -> {check['hint']}")
    counts = {s: sum(1 for c in checks if c.get("status") == s) for s in STATUSES}
    lines.append("")
    lines.append(f"{counts[PASS]} passed, {counts[WARN]} warnings, {counts[FAIL]} failed")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# small probes (module level so tests can patch them)
# ---------------------------------------------------------------------------


def _run(argv: Sequence[str], timeout: float = 4.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(argv), capture_output=True, text=True, check=False, timeout=timeout
    )


def _which(name: str) -> Optional[str]:
    return shutil.which(name)


def _pid_alive(pid: Optional[int]) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _port_listening(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _interface_present(name: str) -> bool:
    """True when network interface ``name`` exists (sysfs first, then ``ip``)."""
    if Path("/sys/class/net").is_dir():
        return Path("/sys/class/net", name).exists()
    if hasattr(socket, "if_nametoindex"):
        try:
            socket.if_nametoindex(name)
            return True
        except OSError:
            return False
    return False


def _binary_version(path: str, args: Sequence[str]) -> str:
    """First non-empty output line of ``path args`` (``openvpn --version`` exits 1)."""
    try:
        completed = _run([path, *args], timeout=3.0)
    except (OSError, subprocess.SubprocessError):
        return ""
    for stream in (completed.stdout or "", completed.stderr or ""):
        for line in stream.splitlines():
            if line.strip():
                return line.strip()[:VERSION_MAX_CHARS]
    return ""


def _install_hint(package: str, *, brew: str = "", apt: str = "") -> str:
    if sys.platform == "darwin":
        return f"Install it with 'brew install {brew or package}'."
    if sys.platform.startswith("linux"):
        return f"Install it with 'sudo apt install {apt or package}' (or your distro's equivalent)."
    return f"Install {package} and make sure it is on PATH."


def _vpn_status() -> Dict[str, Any]:
    from .vpn_backend import VpnBackend

    return VpnBackend().status(check_egress=False)


# ---------------------------------------------------------------------------
# local checks
# ---------------------------------------------------------------------------


def check_python(version_info: Sequence[int] = sys.version_info[:3]) -> CheckResult:
    found = ".".join(str(part) for part in version_info[:3])
    if tuple(version_info[:2]) >= MIN_PYTHON:
        return PASS, f"Python {found} ({sys.executable})", ""
    need = ".".join(str(p) for p in MIN_PYTHON)
    return FAIL, f"Python {found} is too old", f"us-proxy needs Python {need}+; run it with a newer python3."


def _binary_check(
    name: str,
    path: Optional[str],
    version_args: Sequence[str],
    *,
    needed: bool,
    purpose: str,
    hint: str,
) -> CheckResult:
    if not path:
        if needed:
            return WARN, f"{name} not found (needed for {purpose})", hint
        return PASS, f"{name} not installed (only needed for {purpose})", ""
    version = _binary_version(path, version_args)
    return PASS, f"{path}" + (f" - {version}" if version else ""), ""


def check_openvpn() -> CheckResult:
    try:
        from .vpn_backend import openvpn_path

        path = openvpn_path()
    except Exception:
        path = _which("openvpn")
    return _binary_check(
        "openvpn",
        path,
        ["--version"],
        needed=True,
        purpose="'vpn start' and the gateway",
        hint=_install_hint("openvpn"),
    )


def check_tor() -> CheckResult:
    return _binary_check(
        "tor",
        _which("tor"),
        ["--version"],
        needed=True,
        purpose="--mode tor and auto",
        hint=_install_hint("tor"),
    )


def check_wireguard() -> CheckResult:
    return _binary_check(
        "wg",
        _which("wg"),
        ["--version"],
        needed=sys.platform.startswith("linux"),
        purpose="the Linux gateway",
        hint=_install_hint("wireguard-tools"),
    )


def check_singbox() -> CheckResult:
    return _binary_check(
        "sing-box",
        _which("sing-box"),
        ["version"],
        needed=sys.platform.startswith("linux"),
        purpose="the gateway Quick Tunnel",
        hint="Install sing-box from https://sing-box.sagernet.org (bundled in the gateway image).",
    )


def check_privileged_helper() -> CheckResult:
    if sys.platform != "darwin":
        return PASS, "not needed on this platform (macOS only)", ""
    from . import privileged_helper

    status = privileged_helper.helper_status()
    hint = "Run 'us-proxy vpn helper install' (one admin prompt) for password-free tunnels."
    if status.get("installed") and status.get("up_to_date"):
        return PASS, f"installed (version {status.get('version') or '?'})", ""
    if status.get("installed"):
        return WARN, str(status.get("error") or "installed but not usable"), hint
    if status.get("error"):
        return WARN, str(status["error"]), hint
    return WARN, "not installed; every 'vpn start' asks for an admin password", hint


def check_local_proxy(default_port: Optional[int] = None) -> CheckResult:
    from . import server

    state = server.read_state()
    raw_pid = state.get("pid")
    try:
        pid = int(raw_pid) if raw_pid is not None else None
    except (TypeError, ValueError):
        pid = None
    host = str(state.get("host") or server.DEFAULT_HOST)
    if host in ("0.0.0.0", "::", "[::]", ""):
        host = server.DEFAULT_HOST
    try:
        port = int(state.get("port") or default_port or server.DEFAULT_PORT)
    except (TypeError, ValueError):
        port = int(default_port or server.DEFAULT_PORT)
    if pid is not None and _pid_alive(pid):
        mode = state.get("mode") or "-"
        if _port_listening(host, port):
            return PASS, f"running on {host}:{port} (pid {pid}, mode {mode})", ""
        return (
            WARN,
            f"pid {pid} is alive but {host}:{port} is not accepting connections",
            "Restart it: 'us-proxy stop' then 'us-proxy start --daemon'.",
        )
    if pid is not None:
        return (
            WARN,
            f"stale state file: pid {pid} is gone",
            "Run 'us-proxy stop' to clear it.",
        )
    if _port_listening(server.DEFAULT_HOST, port):
        return (
            WARN,
            f"stopped, but another program is listening on {server.DEFAULT_HOST}:{port}",
            f"Start us-proxy on another port: 'us-proxy start --port {port + 1}'.",
        )
    return PASS, f"stopped; port {port} is free", ""


def check_state_dir(path: Optional[Path] = None) -> CheckResult:
    from . import server

    target = Path(path or server.STATE_DIR).expanduser()
    try:
        target.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=target, prefix=".doctor-", delete=True) as handle:
            handle.write(b"ok")
            handle.flush()
    except OSError as exc:
        return (
            FAIL,
            f"{target} is not writable: {exc.strerror or exc}",
            f"Fix ownership: 'sudo chown -R \"$USER\" {target}'.",
        )
    return PASS, f"{target} is writable", ""


def check_dns(host: str = DNS_PROBE_HOST) -> CheckResult:
    started = time.monotonic()
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        return (
            FAIL,
            f"could not resolve {host}: {exc}",
            "Check your network and DNS servers; if a VPN was killed, run 'us-proxy vpn stop'.",
        )
    elapsed = (time.monotonic() - started) * 1000
    addresses = sorted({str(info[4][0]) for info in infos})
    return PASS, f"{host} -> {', '.join(addresses[:3])} ({elapsed:.0f} ms)", ""


def _https_trace(timeout: float) -> Dict[str, str]:
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(HTTPS_PROBE_HOST, 443, timeout=timeout, context=context)
    try:
        conn.request("GET", HTTPS_PROBE_PATH, headers={"User-Agent": "us-proxy-doctor"})
        response = conn.getresponse()
        body = response.read(4096).decode("utf-8", "replace")
        if response.status != 200:
            raise OSError(f"HTTP {response.status}")
    finally:
        conn.close()
    fields: Dict[str, str] = {}
    for line in body.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields[key.strip()] = value.strip()
    return fields


def check_https(timeout: float = NETWORK_TIMEOUT - 1) -> CheckResult:
    started = time.monotonic()
    try:
        fields = _https_trace(timeout)
    except ssl.SSLError as exc:
        return (
            FAIL,
            f"TLS to {HTTPS_PROBE_HOST} failed: {exc}",
            "A wrong system clock or a TLS-intercepting network breaks HTTPS; check the clock check.",
        )
    except (OSError, http.client.HTTPException) as exc:
        return (
            FAIL,
            f"https://{HTTPS_PROBE_HOST} unreachable: {exc}",
            "Check your internet connection; a stuck kill switch blocks traffic until 'us-proxy vpn stop'.",
        )
    elapsed = (time.monotonic() - started) * 1000
    ip = fields.get("ip") or "?"
    loc = fields.get("loc") or "?"
    return PASS, f"reachable in {elapsed:.0f} ms; public IP {ip} ({loc})", ""


def check_ipv6(timeout: float = 3.0) -> CheckResult:
    try:
        probe = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    except OSError:
        return PASS, "IPv6 is disabled on this host (IPv4 only)", ""
    try:
        probe.connect((IPV6_PROBE_HOST, 53))  # UDP connect sends nothing; it only routes.
        source = probe.getsockname()[0]
    except OSError:
        return PASS, "no IPv6 route (IPv4 only)", ""
    finally:
        probe.close()
    if _port_listening(IPV6_PROBE_HOST, 443, timeout=timeout):
        return PASS, f"IPv6 reachable (source {source})", ""
    try:
        tunnel = bool(_vpn_status().get("running"))
    except Exception:
        tunnel = False
    if tunnel:
        return PASS, "IPv6 route present but blocked (expected: the VPN kill switch blocks IPv6)", ""
    return (
        WARN,
        f"IPv6 route via {source} but [{IPV6_PROBE_HOST}]:443 is unreachable",
        "Broken IPv6 slows connections; fix it on the router or turn IPv6 off for this network.",
    )


def _remote_date(timeout: float) -> datetime:
    """Server ``Date`` header: plain HTTP first so a skewed clock cannot break TLS."""
    errors = []
    for conn in (
        http.client.HTTPConnection(HTTPS_PROBE_HOST, 80, timeout=timeout),
        http.client.HTTPSConnection(
            HTTPS_PROBE_HOST, 443, timeout=timeout, context=ssl._create_unverified_context()
        ),
    ):
        try:
            conn.request("HEAD", "/", headers={"User-Agent": "us-proxy-doctor"})
            header = conn.getresponse().getheader("Date")
            if header:
                return email.utils.parsedate_to_datetime(header)
            errors.append("no Date header")
        except (OSError, http.client.HTTPException, ValueError, TypeError) as exc:
            errors.append(str(exc))
        finally:
            conn.close()
    raise OSError("; ".join(errors))


def check_clock(timeout: float = NETWORK_TIMEOUT - 1) -> CheckResult:
    try:
        remote = _remote_date(timeout)
    except OSError as exc:
        return WARN, f"could not read a server Date header: {exc}", "Check your internet connection."
    if remote.tzinfo is None:
        remote = remote.replace(tzinfo=timezone.utc)
    skew = datetime.now(timezone.utc).timestamp() - remote.timestamp()
    direction = "ahead" if skew > 0 else "behind"
    detail = f"local clock is {abs(skew):.0f}s {direction} of {HTTPS_PROBE_HOST}"
    hint = "Turn on automatic date and time; TLS and OpenVPN certificate checks fail on a skewed clock."
    if abs(skew) >= CLOCK_FAIL_SECONDS:
        return FAIL, detail, hint
    if abs(skew) >= CLOCK_WARN_SECONDS:
        return WARN, detail, hint
    return PASS, detail, ""


def check_system_proxy() -> CheckResult:
    if sys.platform != "darwin":
        return PASS, "not applicable (macOS only)", ""
    from .system_proxy import get_system_proxy_status

    try:
        status = get_system_proxy_status()
    except Exception as exc:
        return WARN, f"could not read the system proxy: {exc}", "Run 'us-proxy mac status' for details."
    service = status.get("service") or "-"
    web = status.get("web") or {}
    secure = status.get("secure_web") or {}
    if not (web.get("enabled") or secure.get("enabled")):
        return PASS, f"off ({service})", ""
    server_host = str(web.get("server") or secure.get("server") or "")
    port = int(web.get("port") or secure.get("port") or 0)
    target = f"{server_host}:{port}"
    if server_host in ("127.0.0.1", "localhost", "::1"):
        if _port_listening("127.0.0.1" if server_host == "localhost" else server_host, port):
            return PASS, f"on ({service} -> {target}), proxy is listening", ""
        return (
            FAIL,
            f"on ({service} -> {target}) but nothing is listening there; browsing is broken",
            "Run 'us-proxy start --daemon' or turn it off with 'us-proxy mac off'.",
        )
    return WARN, f"on ({service} -> {target}), not a us-proxy address", "Run 'us-proxy mac status' to review it."


def check_vpn_tunnel() -> CheckResult:
    status = _vpn_status()
    if not status.get("running"):
        if sys.platform != "darwin":
            return PASS, "not running (the system tunnel is macOS only)", ""
        return PASS, "not running", ""
    where = status.get("provider_name") or status.get("provider") or "OpenVPN"
    server = status.get("hostname") or status.get("server") or "?"
    iface = status.get("tunnel_if") or "?"
    detail = f"running via {where} {server} on {iface} (pid {status.get('pid')})"
    if status.get("firewall") is False:
        return (
            WARN,
            detail + "; kill switch OFF",
            "Restart without --no-killswitch so a dropped tunnel cannot leak traffic.",
        )
    return PASS, detail, ""


def doctor_specs(*, port: Optional[int] = None) -> List[CheckSpec]:
    net_hint = "The network did not answer in time; check your connection."
    return [
        CheckSpec("python", "Python version", check_python, 1.0),
        CheckSpec("openvpn", "OpenVPN binary", check_openvpn, 4.0),
        CheckSpec("tor", "Tor binary", check_tor, 4.0),
        CheckSpec("wireguard", "WireGuard tools", check_wireguard, 4.0),
        CheckSpec("singbox", "sing-box binary", check_singbox, 4.0),
        CheckSpec("helper", "One-Click Connect helper", check_privileged_helper, 7.0),
        CheckSpec("local_proxy", "Local proxy", lambda: check_local_proxy(port), 3.0),
        CheckSpec("state_dir", "State directory", check_state_dir, 2.0),
        CheckSpec("dns", "DNS resolution", check_dns, NETWORK_TIMEOUT, FAIL, net_hint),
        CheckSpec("https", "Outbound HTTPS", check_https, NETWORK_TIMEOUT, FAIL, net_hint),
        CheckSpec("ipv6", "IPv6", check_ipv6, NETWORK_TIMEOUT),
        CheckSpec("system_proxy", "macOS system proxy", check_system_proxy, 5.0),
        CheckSpec("clock", "Clock skew", check_clock, NETWORK_TIMEOUT),
        CheckSpec("vpn", "VPN tunnel", check_vpn_tunnel, 4.0),
    ]


def run_doctor(*, port: Optional[int] = None, specs: Optional[Sequence[CheckSpec]] = None) -> Dict[str, Any]:
    return build_report(run_checks(specs if specs is not None else doctor_specs(port=port)))


#: Checks that need the internet; ``doctor --offline`` skips them.
NETWORK_CHECK_IDS = frozenset({"dns", "https", "ipv6", "clock"})


def run_host_diagnostics(
    *,
    port: Optional[int] = None,
    offline: bool = False,
    observer: Optional[Callable[[str, float, str], None]] = None,
) -> Dict[str, Any]:
    """``us-proxy doctor``: local checks, plus network probes unless ``offline``."""
    specs = doctor_specs(port=port)
    if offline:
        specs = [spec for spec in specs if spec.id not in NETWORK_CHECK_IDS]
    report = build_report(run_checks(specs, observer=observer))
    if offline:
        report["offline"] = True
    return report


# ---------------------------------------------------------------------------
# gateway checks (Linux container)
# ---------------------------------------------------------------------------


def _gateway_status(gateway: Any) -> Dict[str, Any]:
    status_fn = getattr(gateway, "status", None)
    if not callable(status_fn):
        return {}
    try:
        try:
            data = status_fn(check_egress=False)
        except TypeError:
            data = status_fn()
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def check_gateway_tun(status: Dict[str, Any], iface: str = "tun0") -> CheckResult:
    present = _interface_present(iface)
    running = bool(status.get("running"))
    if running and status.get("mode") == "home":
        # The Home Server exit leaves via the gateway's own uplink; tun0 is unused.
        where = status.get("country_name") or status.get("country") or "?"
        return PASS, f"Home Server exit active ({where}); {iface} not used", ""
    if running and present:
        where = " ".join(
            str(part)
            for part in (
                status.get("provider_name") or status.get("provider") or "OpenVPN",
                status.get("server"),
            )
            if part
        )
        return PASS, f"{iface} up; {where} ({status.get('country') or '?'})", ""
    if running:
        return FAIL, f"VPN reports connected but {iface} is missing", "Reconnect from the web app or rotate to another relay."
    if status.get("connecting"):
        return WARN, f"connecting; {iface} {'present' if present else 'not up yet'}", ""
    if present:
        return WARN, f"{iface} exists but the VPN is not marked connected", "Disconnect and reconnect to reset the tunnel."
    return WARN, "VPN disconnected; phones use the gateway's own connection", "Pick a country and connect."


def check_gateway_wg(status: Dict[str, Any], iface: str = "wg0") -> CheckResult:
    if not _interface_present(iface):
        return (
            FAIL,
            f"{iface} is missing",
            "Run the container with NET_ADMIN and /dev/net/tun, and without --no-bootstrap.",
        )
    peer = "peer connected" if status.get("wg_peer_connected") else "no recent peer handshake"
    return PASS, f"{iface} up; {peer}", ""


def check_gateway_firewall(status: Dict[str, Any]) -> CheckResult:
    from .linux_gateway import TUNNEL_OUT6_CHAIN, TUNNEL_OUT_CHAIN

    if not _which("iptables"):
        return WARN, "iptables not found", "Run the gateway inside its Docker image, which ships iptables."
    missing = []
    for tool, chain in (("iptables", TUNNEL_OUT_CHAIN), ("ip6tables", TUNNEL_OUT6_CHAIN)):
        try:
            completed = _run([tool, "-S", chain], timeout=3.0)
        except (OSError, subprocess.SubprocessError):
            missing.append(chain)
            continue
        if completed.returncode != 0:
            missing.append(chain)
    try:
        forward = _run(["iptables", "-S", "FORWARD"], timeout=3.0)
        drop_policy = "-P FORWARD DROP" in (forward.stdout or "")
    except (OSError, subprocess.SubprocessError):
        drop_policy = False
    hint = "Restart the gateway container so bootstrap re-applies the firewall."
    if missing:
        return FAIL, f"kill-switch chain(s) missing: {', '.join(missing)}", hint
    if not drop_policy:
        return FAIL, "FORWARD policy is not DROP; client traffic can bypass tun0", hint
    if status.get("killswitch") is False:
        return WARN, "chains present, kill switch disabled in settings", "Turn the kill switch on in the web app."
    return PASS, f"{TUNNEL_OUT_CHAIN}/{TUNNEL_OUT6_CHAIN} present, FORWARD policy DROP", ""


def check_gateway_singbox(gateway: Any, status: Dict[str, Any]) -> CheckResult:
    ready = status.get("tunnel_ready")
    if ready is None:
        stats_fn = getattr(gateway, "tunnel_stats", None)
        if callable(stats_fn):
            try:
                stats = stats_fn()
            except Exception:
                stats = {}
            ready = bool(stats.get("tunnel_ready")) if isinstance(stats, dict) and "tunnel_ready" in stats else None
    if ready is None:
        return WARN, "this gateway build has no Quick Tunnel", ""
    if ready:
        active = int(status.get("tunnel_active_conns") or 0)
        return PASS, f"sing-box running; {active} active tunnel connection(s)", ""
    return (
        WARN,
        "sing-box is not running; Quick Tunnel profiles will not connect",
        "Check that sing-box is installed in the image and see the container log.",
    )


def gateway_specs(gateway: Any) -> List[CheckSpec]:
    cache: Dict[str, Dict[str, Any]] = {}
    lock = threading.Lock()

    def status() -> Dict[str, Any]:
        with lock:
            if "status" not in cache:
                cache["status"] = _gateway_status(gateway)
            return cache["status"]

    data_dir = getattr(gateway, "data_dir", None)
    net_hint = "The gateway's network did not answer in time."
    specs = [
        CheckSpec("python", "Python version", check_python, 1.0),
        CheckSpec("openvpn", "OpenVPN binary", check_openvpn, 4.0),
        CheckSpec("wireguard", "WireGuard tools", check_wireguard, 4.0),
        CheckSpec("singbox_binary", "sing-box binary", check_singbox, 4.0),
        CheckSpec("tun0", "OpenVPN tunnel (tun0)", lambda: check_gateway_tun(status()), 5.0),
        CheckSpec("wg0", "WireGuard (wg0)", lambda: check_gateway_wg(status()), 5.0),
        CheckSpec("killswitch", "Kill-switch firewall", lambda: check_gateway_firewall(status()), 8.0),
        CheckSpec("singbox", "Quick Tunnel (sing-box)", lambda: check_gateway_singbox(gateway, status()), 5.0),
        CheckSpec("dns", "DNS resolution", check_dns, NETWORK_TIMEOUT, FAIL, net_hint),
        CheckSpec("https", "Outbound HTTPS", check_https, NETWORK_TIMEOUT, FAIL, net_hint),
        CheckSpec("clock", "Clock skew", check_clock, NETWORK_TIMEOUT),
    ]
    if data_dir:
        specs.insert(4, CheckSpec("data_dir", "Data directory", lambda: check_state_dir(Path(data_dir)), 2.0))
    return specs


def run_gateway_diagnostics(
    gateway: Any, *, observer: Optional[Callable[[str, float, str], None]] = None
) -> Dict[str, Any]:
    return build_report(run_checks(gateway_specs(gateway), observer=observer))
