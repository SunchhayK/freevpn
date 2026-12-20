"""Command line interface for ``us-proxy``.

Subcommands cover the whole lifecycle: running the local forward proxy in the
foreground or as a background daemon, inspecting the egress, refreshing the
free US proxy pool, exporting VPNGate OpenVPN profiles, flipping the macOS
system proxy, and driving the US-only Tor daemon.

``main(args)`` accepts an explicit argument list so the CLI can be tested
without touching ``sys.argv``.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Dict, List, Optional, TextIO

from . import __version__
from . import json_contract
from . import privileged_helper
from . import web_app
from .geo import (
    COUNTRY_ALIASES,
    SUPPORTED_COUNTRIES,
    GeoInfo,
    GeoLookupError,
    country_name,
    format_location,
    get_geo,
    lookup_ip_locations,
    normalize_country,
)
from .pool import ProxyPool
from .server import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    IDLE_TIMEOUT,
    MAX_CONNECTIONS,
    MAX_CONNECTIONS_PER_PEER,
    MODES,
    PortInUseError,
    ProxyServerError,
    clear_state,
    fetch_stats,
    process_start_time,
    read_state,
    run_server,
)
from .system_proxy import (
    SystemProxyError,
    disable_system_proxy,
    enable_system_proxy,
    get_system_proxy_status,
)
from .tor_backend import TorBackend, TorError, TorStatus
from .vpn_backend import (
    EGRESS_DOWN,
    EGRESS_NOT_US,
    EGRESS_US,
    ERROR_LOCK_BUSY,
    ERROR_OPENVPN_NOT_FOUND,
    ERROR_START_CANCELLED,
    LIVE_PROBE_MAX_WAIT,
    VpnBackend,
    VpnBackendError,
    VpnLockBusy,
    VpnStartCancelled,
    location_fields,
)
from . import latency
from .vpn_providers import (
    PROVIDERS,
    VpnProviderError,
    enrich_locations,
    fetch_all_servers,
    get_provider,
    list_all_countries,
    list_providers,
)
from .vpngate import (
    OpenVpnNotFoundError,
    VpnGateError,
    export_ovpn,
    get_servers,
    get_us_servers,
    list_available_countries,
    openvpn_available,
    render_export,
    write_private,
)
from .share import serve_profile

__all__ = ["build_parser", "main"]

PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_DIR.parent

DAEMON_START_TIMEOUT = 5.0
DAEMON_POLL_INTERVAL = 0.1
STOP_TIMEOUT = 5.0


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def _pid_is_alive(pid: int) -> bool:
    """True when ``pid`` exists (any owner)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _process_command(pid: int) -> Optional[str]:
    """Command line of ``pid``, or None when unavailable.

    Linux: ``/proc/PID/cmdline`` (NUL-separated argv, empty for a zombie or
    kernel thread).  Elsewhere ``ps -ww -o command=``: without ``-ww`` the
    Linux (procps-ng) ``ps`` cuts the line at 80 columns, which can drop the
    trailing ``us-proxy`` token :data:`_PROXY_COMMAND` looks for.
    """
    try:
        with open(f"/proc/{int(pid)}/cmdline", "rb") as handle:
            raw = handle.read()
    except (OSError, ValueError):
        pass
    else:
        argv = raw.rstrip(b"\0").split(b"\0")
        return " ".join(part.decode("utf-8", "replace") for part in argv) or None
    try:
        result = subprocess.run(
            ["ps", "-ww", "-o", "command=", "-p", str(int(pid))],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    command = result.stdout.strip()
    return command or None


def _stats_pid(state: Dict[str, Any]) -> Optional[int]:
    """PID reported by the proxy listening on the recorded port, or None."""
    try:
        data = fetch_stats(str(state.get("host") or DEFAULT_HOST), int(state.get("port") or 0))
    except Exception:  # noqa: BLE001 - unreachable, refused or not a us-proxy
        return None
    pid = data.get("pid")
    return pid if isinstance(pid, int) and not isinstance(pid, bool) else None


def _stats_reachable(state: Dict[str, Any]) -> bool:
    """True when *a* us-proxy answers on the recorded port (daemons from
    3.5.0 and older answer without a PID)."""
    try:
        fetch_stats(str(state.get("host") or DEFAULT_HOST), int(state.get("port") or 0))
    except Exception:  # noqa: BLE001 - unreachable, refused or not a us-proxy
        return False
    return True


# An argv token that is the proxy itself: ``python -m us_proxy[.cli]``, the
# ``us-proxy`` launcher (bare or by path) or ``us_proxy/cli.py``.  A plain
# substring test would match an editor open on ``us_proxy/server.py``.
_PROXY_COMMAND = re.compile(
    r"(?:^|\s)(?:-m\s+us_proxy(?:\.cli)?|(?:\S*/)?us-proxy|(?:\S*/)?us_proxy/cli\.py)(?=\s|$)"
)


def _state_is_proxy(state: Dict[str, Any]) -> bool:
    """True when the state file's PID is the proxy that wrote it.

    The state file can outlive the daemon (SIGKILL, power loss) and PIDs are
    recycled, so a PID alone is never enough to signal.  A proxy answering on
    the recorded port with the same PID settles it; otherwise the process's
    command line must name the proxy as a whole argv token and its start time
    must match what the daemon recorded for itself.  When the OS cannot
    report one the answer is no: a wrong "yes" sends SIGTERM to an unrelated
    process.

    State files written by 3.5.0 and older carry no start time (and those
    daemons report no PID).  For them the argv match counts only while a
    proxy still answers on the recorded port, so a stale file whose PID was
    recycled is refused; the next ``start`` records a start time.
    """
    pid = _state_pid(state)
    if not pid:
        return False
    reported = _stats_pid(state)
    if reported is not None:
        return reported == pid
    command = _process_command(pid)
    if command is None or not _PROXY_COMMAND.search(command):
        return False
    recorded = state.get("proc_start")
    if not recorded:
        return _stats_reachable(state)
    actual = process_start_time(pid)
    return actual is not None and actual == str(recorded)


def _resolve_country(raw: Optional[str], fallback: str = "US") -> Optional[str]:
    """Normalise a ``--country`` value, printing a friendly error on failure."""
    try:
        return normalize_country(raw or fallback)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return None


def _add_country_argument(parser: argparse.ArgumentParser) -> None:
    """Attach the shared ``--country``/``-c`` egress selector to a subcommand."""
    parser.add_argument(
        "--country",
        "-c",
        default=None,
        help=(
            "egress country as a code or name such as 'SG' or 'Singapore' "
            "(default: US; see './us-proxy countries')"
        ),
    )


def _signal_process(pid: int, sig: int) -> None:
    os.kill(pid, sig)


def _state_pid(state: Dict[str, Any]) -> Optional[int]:
    pid = state.get("pid")
    if pid is None:
        return None
    try:
        return int(pid)
    except (TypeError, ValueError):
        return None


def _state_running(state: Dict[str, Any]) -> bool:
    pid = _state_pid(state)
    return bool(pid and _pid_is_alive(pid))


WILDCARD_HOSTS = {"0.0.0.0", "::", "[::]"}


def _client_host(host: Any) -> str:
    """Map a listen address onto a host clients can actually connect to."""
    text = str(host or "").strip()
    if not text or text in WILDCARD_HOSTS:
        return DEFAULT_HOST
    return text


def _format_host_port(host: str, port: int) -> str:
    """Format ``host:port``, bracketing IPv6 literals."""
    formatted = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{formatted}:{port}"


def _running_state() -> Optional[Dict[str, Any]]:
    """State of a proxy that is running and listening on a usable port."""
    state = read_state()
    if not state or not state.get("port"):
        return None
    pid = _state_pid(state)
    if pid is not None and not _pid_is_alive(pid):
        return None
    return state


def _wait_for_state(
    process: Optional[subprocess.Popen] = None,
    timeout: float = DAEMON_START_TIMEOUT,
) -> Optional[Dict[str, Any]]:
    """Poll the state file until the proxy reports running or the timeout."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = read_state()
        if _state_running(state):
            return state
        if process is not None and process.poll() is not None:
            return None
        time.sleep(DAEMON_POLL_INTERVAL)
    return None


def _wait_for_exit(pid: int, timeout: float = STOP_TIMEOUT) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _pid_is_alive(pid):
            return True
        time.sleep(DAEMON_POLL_INTERVAL)
    return not _pid_is_alive(pid)


def _raise_keyboard_interrupt(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt


def _install_signal_handlers() -> Dict[int, Any]:
    """Turn SIGINT/SIGTERM into KeyboardInterrupt for a clean shutdown."""
    previous: Dict[int, Any] = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            previous[sig] = signal.getsignal(sig)
            signal.signal(sig, _raise_keyboard_interrupt)
        except (ValueError, OSError, AttributeError):
            # Not the main thread (or the platform lacks the signal).
            pass
    return previous


def _restore_signal_handlers(previous: Dict[int, Any]) -> None:
    for sig, handler in previous.items():
        try:
            signal.signal(sig, handler)
        except (ValueError, OSError, AttributeError):
            pass


def _geo_line(label: str, info: GeoInfo) -> str:
    location = info.city or info.region or "-"
    country = info.country or info.country_code or "unknown"
    code = f" ({info.country_code})" if info.country_code else ""
    network = info.isp or info.org or "-"
    return f"{label:<16}{info.ip}  |  {country}{code}  |  {location}  |  {network}"


def _latency_text(latency: Optional[float]) -> str:
    return f"{latency * 1000:.0f} ms" if latency is not None else "-"


def _pool_table(proxies: Sequence[Any], country: str = "US") -> None:
    if not proxies:
        print(f"No live {country} proxies found.")
        return
    print(f"{'#':<4}{'Proxy':<26}{'Latency':>10}")
    print("-" * 40)
    for index, proxy in enumerate(proxies, start=1):
        print(f"{index:<4}{proxy.address:<26}{_latency_text(proxy.latency):>10}")


# ---------------------------------------------------------------------------
# start / stop / status
# ---------------------------------------------------------------------------


def _start_daemon(args: argparse.Namespace, country: str = "US") -> int:
    state = read_state()
    if _state_running(state):
        if _state_is_proxy(state):
            print(
                f"Proxy is already running on {state.get('host')}:{state.get('port')} "
                f"(pid {state.get('pid')})."
            )
            return 1
        # A recycled PID: the daemon that wrote the file is gone.
        clear_state()
    elif state:
        clear_state()

    command = [
        sys.executable,
        "-m",
        "us_proxy.cli",
        "start",
        "--host",
        args.host,
        "--port",
        str(args.port),
        "--mode",
        args.mode,
        "--pool-size",
        str(args.pool_size),
    ]
    if country != "US":
        command += ["--country", country]
    socks_port = getattr(args, "socks_port", None)
    if socks_port is not None:
        command += ["--socks-port", str(socks_port)]
    rules = getattr(args, "rules", None)
    if rules:
        command += ["--rules", str(rules)]
    auth_file = getattr(args, "auth_file", None)
    if auth_file:
        command += ["--auth-file", str(auth_file)]
    if getattr(args, "allow_lan_destinations", False):
        command.append("--allow-lan-destinations")
    if getattr(args, "public_pac", False):
        command.append("--public-pac")
    max_connections = getattr(args, "max_connections", None)
    if max_connections is not None and int(max_connections) != MAX_CONNECTIONS:
        command += ["--max-connections", str(int(max_connections))]
    per_peer = getattr(args, "max_connections_per_peer", None)
    if per_peer is not None and int(per_peer) != MAX_CONNECTIONS_PER_PEER:
        command += ["--max-connections-per-peer", str(int(per_peer))]
    idle_timeout = getattr(args, "idle_timeout", None)
    if idle_timeout is not None and float(idle_timeout) != IDLE_TIMEOUT:
        command += ["--idle-timeout", str(idle_timeout)]
    env = dict(os.environ)
    auth = getattr(args, "auth", None)
    if auth:
        env["US_PROXY_AUTH"] = str(auth)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(PROJECT_ROOT) + (os.pathsep + existing if existing else "")
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            cwd=str(PROJECT_ROOT),
            env=env,
        )
    except OSError as exc:
        print(f"Could not launch the background proxy: {exc}", file=sys.stderr)
        return 1

    started = _wait_for_state(process)
    if started is None:
        if process.poll() is not None:
            print(
                "The background proxy exited before it finished starting. "
                "Run it in the foreground to see the error.",
                file=sys.stderr,
            )
        else:
            print(
                f"Timed out after {DAEMON_START_TIMEOUT:.0f}s waiting for the "
                "background proxy to start.",
                file=sys.stderr,
            )
        return 1

    host = started.get("host", args.host)
    port = started.get("port", args.port)
    print(f"US proxy started in the background (pid {started.get('pid')}).")
    print(f"Listening on http://{host}:{port} (mode={started.get('mode', args.mode)}).")
    print(f"Test it with: curl -x http://{host}:{port} https://ipinfo.io")
    print("Stop it with: ./us-proxy stop")
    return 0


def _read_auth_file(path: str) -> str:
    """``USER:PASS`` from the first non-comment line of ``path`` (0600 advised)."""
    target = Path(path).expanduser()
    try:
        mode = stat.S_IMODE(target.stat().st_mode)
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read auth file {target}: {exc}") from exc
    if mode & 0o077:
        print(
            f"Warning: {target} is readable by other users (mode {mode:04o}); "
            "chmod 600 it.",
            file=sys.stderr,
        )
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            if ":" not in line:
                raise ValueError(f"auth file {target} must contain USER:PASS")
            return line
    raise ValueError(f"auth file {target} is empty")


def _resolve_auth(args: argparse.Namespace) -> Optional[str]:
    """Credentials from --auth-file, --auth or US_PROXY_AUTH, warning about argv."""
    auth_file = getattr(args, "auth_file", None)
    if auth_file:
        return _read_auth_file(auth_file)
    auth = getattr(args, "auth", None)
    if auth:
        print(
            "Warning: --auth puts the password in the process list (ps); "
            "prefer --auth-file or the US_PROXY_AUTH environment variable.",
            file=sys.stderr,
        )
        return str(auth)
    return os.environ.get("US_PROXY_AUTH") or None


def _warn_if_exposed(host: str, auth: Optional[str]) -> None:
    text = str(host or "").strip().strip("[]")
    if text.lower() in {"localhost", "127.0.0.1", "::1"} or text.startswith("127."):
        return
    if not auth:
        print(
            f"Warning: listening on {host} without authentication; anyone who can "
            "reach this port can use the proxy. Add --auth-file or --auth.",
            file=sys.stderr,
        )


def _cmd_start(args: argparse.Namespace) -> int:
    country = _resolve_country(getattr(args, "country", None), "US")
    if country is None:
        return 1
    try:
        auth = _resolve_auth(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    _warn_if_exposed(args.host, auth)
    if args.daemon:
        return _start_daemon(args, country)

    pool = None
    if args.mode in {"pool", "auto"}:
        pool = (
            ProxyPool(max_proxies=max(1, int(args.pool_size)))
            if country == "US"
            else ProxyPool(max_proxies=max(1, int(args.pool_size)), country=country)
        )
    tor = None
    if args.mode in {"tor", "auto"}:
        tor = TorBackend() if country == "US" else TorBackend(country=country)

    socks_port = getattr(args, "socks_port", None)
    rules = getattr(args, "rules", None)

    print(
        f"Starting {country} proxy on http://{args.host}:{args.port} (mode={args.mode})."
    )
    if socks_port is not None:
        print(f"SOCKS5 listener on socks5://{args.host}:{socks_port}.")
    print("Press Ctrl+C to stop.")

    previous = _install_signal_handlers()
    try:
        extra_kwargs: Dict[str, Any] = {}
        if socks_port is not None:
            extra_kwargs["socks_port"] = int(socks_port)
        if rules:
            extra_kwargs["rules"] = rules
        if auth:
            extra_kwargs["auth"] = auth
        if getattr(args, "allow_lan_destinations", False):
            extra_kwargs["allow_lan_destinations"] = True
        if getattr(args, "public_pac", False):
            extra_kwargs["public_pac"] = True
        max_connections = getattr(args, "max_connections", None)
        if max_connections is not None and int(max_connections) != MAX_CONNECTIONS:
            extra_kwargs["max_connections"] = int(max_connections)
        per_peer = getattr(args, "max_connections_per_peer", None)
        if per_peer is not None and int(per_peer) != MAX_CONNECTIONS_PER_PEER:
            extra_kwargs["max_connections_per_peer"] = int(per_peer)
        idle_timeout = getattr(args, "idle_timeout", None)
        if idle_timeout is not None and float(idle_timeout) != IDLE_TIMEOUT:
            extra_kwargs["idle_timeout"] = float(idle_timeout) or None
        run_server(
            host=args.host,
            port=args.port,
            mode=args.mode,
            pool=pool,
            tor=tor,
            **extra_kwargs,
        )
    except PortInUseError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except ProxyServerError as exc:
        print(f"Proxy server error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        _restore_signal_handlers(previous)

    print("Proxy stopped.")
    return 0


def _cmd_stop(args: argparse.Namespace) -> int:
    stream: TextIO = getattr(args, "_stream", None) or sys.stdout
    state = read_state()
    pid = _state_pid(state)
    if pid is None or not _pid_is_alive(pid):
        clear_state()
        print("Proxy is not running.", file=stream)
        return 0
    if not _state_is_proxy(state):
        # Never signal a PID we cannot tie to the proxy that wrote the file.
        clear_state()
        print(
            f"Stale state file: pid {pid} is not a us-proxy process (or cannot be "
            "verified); removed it without stopping anything.",
            file=sys.stderr,
        )
        return 1

    print(f"Stopping proxy (pid {pid})...", file=stream)
    try:
        _signal_process(pid, signal.SIGTERM)
    except ProcessLookupError:
        clear_state()
        print("Proxy is not running.", file=stream)
        return 0
    except OSError as exc:
        print(f"Could not stop proxy pid {pid}: {exc}", file=sys.stderr)
        return 1

    if _wait_for_exit(pid, timeout=args.timeout):
        clear_state()
        print(f"Proxy stopped (pid {pid}).", file=stream)
        return 0

    print(
        f"Proxy did not exit within {args.timeout:.0f}s; sending SIGKILL.",
        file=sys.stderr,
    )
    try:
        _signal_process(pid, signal.SIGKILL)
    except OSError:
        pass
    clear_state()
    print(f"Proxy killed (pid {pid}).", file=stream)
    return 0


def _print_system_proxy() -> None:
    try:
        status = get_system_proxy_status()
    except SystemProxyError as exc:
        print(f"System proxy: unavailable ({exc})")
        return

    service = status.get("service", "-")
    web = status.get("web") or {}
    secure = status.get("secure_web") or {}
    enabled = bool(web.get("enabled") or secure.get("enabled"))
    if enabled:
        server = web.get("server") or secure.get("server") or "-"
        port = web.get("port") or secure.get("port") or "-"
        print(f"System proxy: ON  ({service} -> {server}:{port})")
    else:
        print(f"System proxy: OFF ({service})")


def _cmd_status(args: argparse.Namespace) -> int:
    state = read_state()
    running = _state_running(state)
    pid = _state_pid(state)
    host = state.get("host", DEFAULT_HOST)
    port = state.get("port", DEFAULT_PORT)
    mode = state.get("mode", "-")

    raw_country = getattr(args, "country", None)
    if raw_country:
        country = _resolve_country(raw_country, "US")
        if country is None:
            return 1
    else:
        country = _resolve_country(state.get("country") or "US", "US") or "US"

    print("us-proxy status")
    print("=" * 15)
    if running:
        print(
            f"Local proxy : RUNNING on {_format_host_port(str(host), int(port))} "
            f"(pid {pid}, mode={mode})"
        )
    else:
        print("Local proxy : STOPPED")

    try:
        direct = get_geo(use_cache=False)
    except GeoLookupError as exc:
        print(f"Direct IP   : unavailable ({exc})")
    else:
        print(_geo_line("Direct IP", direct))

    if running:
        proxy_url = f"http://{_format_host_port(_client_host(host), int(port))}"
        try:
            proxied = get_geo(proxy=proxy_url, use_cache=False)
        except GeoLookupError as exc:
            print(f"Proxied IP  : unavailable through {proxy_url} ({exc})")
            print("Egress STATUS : UNKNOWN")
        else:
            print(_geo_line("Proxied IP", proxied))
            if country == "US":
                verdict = "YES (US)" if proxied.is_us else "NO (Not US)"
            elif proxied.is_country(country):
                verdict = f"YES ({country})"
            else:
                verdict = f"NO (Not {country}, got {proxied.country_code or 'unknown'})"
            print(f"Egress STATUS : {verdict}")
    else:
        print("Proxied IP  : -")
        print("Egress STATUS : NOT RUNNING")

    _print_system_proxy()
    return 0


# ---------------------------------------------------------------------------
# connectivity test
# ---------------------------------------------------------------------------


def _cmd_test(args: argparse.Namespace) -> int:
    state = _running_state()
    proxy_url = args.proxy
    if proxy_url is None:
        if state is not None:
            proxy_url = (
                f"http://{_format_host_port(_client_host(state.get('host')), int(state['port']))}"
            )
        else:
            proxy_url = f"http://{DEFAULT_HOST}:{DEFAULT_PORT}"

    raw_country = getattr(args, "country", None)
    if raw_country:
        country = _resolve_country(raw_country, "US")
        if country is None:
            return 1
    else:
        country = _resolve_country((state or {}).get("country") or "US", "US") or "US"

    print(f"Testing egress through {proxy_url} ...")
    started = time.monotonic()
    try:
        info = get_geo(proxy=proxy_url, use_cache=False)
    except GeoLookupError as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        print(
            "Is the proxy running? Start it with './us-proxy start'.", file=sys.stderr
        )
        return 1
    elapsed = time.monotonic() - started

    print(f"Public IP : {info.ip}")
    print(
        f"Country   : {info.country or 'unknown'}"
        + (f" ({info.country_code})" if info.country_code else "")
    )
    print(f"City      : {info.city or '-'}")
    print(f"ISP       : {info.isp or info.org or '-'}")
    print(f"Latency   : {elapsed * 1000:.0f} ms")
    if country == "US":
        if info.is_us:
            print("Egress    : YES - traffic exits in the United States.")
            return 0
        print("Egress    : NO - traffic does not exit in the United States.")
        return 0
    if info.is_country(country):
        print(
            f"Egress    : YES - traffic exits in {country_name(country)} ({country})."
        )
    else:
        print(
            f"Egress    : NO - traffic does not exit in "
            f"{country_name(country)} ({country})."
        )
    return 0


# ---------------------------------------------------------------------------
# pool
# ---------------------------------------------------------------------------


def _run_pool_refresh(args: argparse.Namespace, success_message: str) -> int:
    limit = max(1, int(args.limit))
    country = _resolve_country(getattr(args, "country", None), "US")
    if country is None:
        return 1
    pool = (
        ProxyPool(max_proxies=limit)
        if country == "US"
        else ProxyPool(max_proxies=limit, country=country)
    )
    print(f"Scraping and validating free {country} proxies (this can take ~30s) ...")
    try:
        count = pool.refresh_sync()
    except Exception as exc:  # noqa: BLE001 - surface any scraper failure to the user
        print(f"Pool refresh failed: {exc}", file=sys.stderr)
        return 1

    print(success_message.format(count=count, country=country))
    for error in getattr(pool, "last_errors", []) or []:
        print(f"  source error: {error}", file=sys.stderr)
    _pool_table(pool.list_proxies(), country)
    return 0 if count else 1


def _cmd_pool_list(args: argparse.Namespace) -> int:
    return _run_pool_refresh(args, "Verified {count} live {country} proxies.")


def _cmd_pool_refresh(args: argparse.Namespace) -> int:
    return _run_pool_refresh(args, "Pool refreshed: {count} live {country} proxies.")


# ---------------------------------------------------------------------------
# vpngate
# ---------------------------------------------------------------------------


def _cmd_vpngate_list(args: argparse.Namespace) -> int:
    country = _resolve_country(getattr(args, "country", None), "US")
    if country is None:
        return 1
    try:
        if country == "US":
            servers = get_us_servers(limit=max(1, int(args.limit)))
        else:
            servers = get_servers(country=country, limit=max(1, int(args.limit)))
    except VpnGateError as exc:
        print(f"Could not load VPNGate servers: {exc}", file=sys.stderr)
        return 1

    if not servers:
        if country == "US":
            print("No US VPNGate servers available right now.")
        else:
            print(
                f"No {country} ({country_name(country)}) VPNGate servers "
                "available right now."
            )
        return 1

    print(f"{'IP':<16}{'Hostname':<30}{'Score':>7}{'Speed':>12}{'Ping':>7}")
    print("-" * 72)
    for server in servers:
        print(
            f"{server.ip:<16}{server.hostname:<30}{server.score:>7}"
            f"{server.speed_mbps:>9} Mbps{server.ping:>6} ms"
        )
    return 0


def _cmd_vpngate_export(args: argparse.Namespace) -> int:
    country = _resolve_country(getattr(args, "country", None), "US")
    if country is None:
        return 1
    if args.index < 0:
        print("--index must be zero or greater.", file=sys.stderr)
        return 1
    try:
        if country == "US":
            servers = get_us_servers(limit=args.index + 1)
        else:
            servers = get_servers(country=country, limit=args.index + 1)
    except VpnGateError as exc:
        print(f"Could not load VPNGate servers: {exc}", file=sys.stderr)
        return 1

    if args.index >= len(servers):
        print(
            f"No server at index {args.index}; only {len(servers)} {country} "
            "servers were found.",
            file=sys.stderr,
        )
        return 1

    server = servers[args.index]
    try:
        # Sanitised (no up/down/script-security from the provider) and 0600.
        if args.embed_credentials:
            target = export_ovpn(server, args.output, with_credentials=True)
        else:
            target = export_ovpn(server, args.output)
    except (VpnGateError, OSError) as exc:
        print(f"Could not write {args.output}: {exc}", file=sys.stderr)
        return 1

    print(f"Saved {server.hostname or server.ip} profile to {target}")
    if args.embed_credentials:
        print("Embedded the shared VPNGate login (vpn/vpn); no prompt on import.")
    if not openvpn_available():
        print("OpenVPN is not installed. Install it with 'brew install openvpn'.")
    return 0


def _cmd_vpngate_share(args: argparse.Namespace) -> int:
    country = _resolve_country(getattr(args, "country", None), "US")
    if country is None:
        return 1
    if args.index < 0:
        print("--index must be zero or greater.", file=sys.stderr)
        return 1
    # The port is not bound until the live server list has been fetched, which
    # can take 10-30s. Say so, so a phone opening the URL meanwhile is not read
    # as a broken share.
    print(
        f"Fetching the {country} server list from VPNGate (can take 10-30s)...",
        file=sys.stderr,
    )
    try:
        if country == "US":
            servers = get_us_servers(limit=args.index + 1)
        else:
            servers = get_servers(country=country, limit=args.index + 1)
    except VpnGateError as exc:
        print(f"Could not load VPNGate servers: {exc}", file=sys.stderr)
        return 1

    if args.index >= len(servers):
        print(
            f"No server at index {args.index}; only {len(servers)} {country} "
            "servers were found.",
            file=sys.stderr,
        )
        return 1

    server = servers[args.index]
    if not server.config.strip():
        print(
            f"Server {server.hostname or server.ip} has no OpenVPN config.",
            file=sys.stderr,
        )
        return 1
    try:
        # The phone imports this verbatim: strip anything the provider could
        # use to run a script there, then add the shared login.
        config = render_export(server.config, with_credentials=True)
    except VpnGateError as exc:
        print(
            f"Server {server.hostname or server.ip}: {exc}.",
            file=sys.stderr,
        )
        return 1

    if args.output:
        target = Path(args.output).expanduser()
    else:
        target = (
            Path.home() / ".us-proxy" / "share" / f"{country.lower()}-vpn.ovpn"
        )
    try:
        write_private(target, config)
    except OSError as exc:
        print(f"Could not write {target}: {exc}", file=sys.stderr)
        return 1

    return serve_profile(
        target,
        host=args.host,
        port=args.port,
        once=args.once,
        timeout=args.timeout,
        show_qr=(not args.no_qr) and sys.stdout.isatty(),
    )


# ---------------------------------------------------------------------------
# countries
# ---------------------------------------------------------------------------


def _country_aliases(code: str) -> str:
    name = SUPPORTED_COUNTRIES.get(code, "").lower()
    aliases = sorted(
        alias
        for alias, mapped in COUNTRY_ALIASES.items()
        if mapped == code and alias != name
    )
    return ", ".join(aliases)


def _cmd_countries(args: argparse.Namespace) -> int:
    print("Supported egress countries:")
    print(f"{'Code':<6}{'Country':<22}{'Aliases'}")
    print("-" * 72)
    for code, name in SUPPORTED_COUNTRIES.items():
        print(f"{code:<6}{name:<22}{_country_aliases(code)}")
    print()
    print("Examples:")
    print("  ./us-proxy vpn start --country SG")
    print("  ./us-proxy start --country SG")
    print("  ./us-proxy tor start --country SG")
    print("  ./us-proxy pool list --country SG")
    if getattr(args, "live", False):
        print()
        print("Live VPNGate countries:")
        return _print_vpngate_countries()
    return 0


def _print_vpngate_countries() -> int:
    try:
        rows = list_available_countries()
    except VpnGateError as exc:
        print(f"Could not load VPNGate countries: {exc}", file=sys.stderr)
        return 1
    if not rows:
        print(
            "No VPNGate countries with active OpenVPN servers were reported right now."
        )
        return 0
    print(f"{'Code':<6}{'Country':<24}{'Servers':>8}")
    print("-" * 38)
    for row in rows:
        print(f"{row['code']:<6}{row['name']:<24}{row['servers']:>8}")
    return 0


def _cmd_vpngate_countries(args: argparse.Namespace) -> int:
    return _print_vpngate_countries()


def _cmd_vpn_countries(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    probe = bool(getattr(args, "probe", False))
    raw_provider = getattr(args, "provider", None)
    if not json_mode and not raw_provider and not probe:
        return _print_vpngate_countries()

    provider: Optional[str] = None
    if raw_provider is not None and str(raw_provider).strip():
        cand = str(raw_provider).strip().lower()
        if cand == "auto":
            cand = "all"
        if cand != "all":
            try:
                get_provider(cand)
            except VpnProviderError as exc:
                if json_mode:
                    _print_json({"ok": False, "error": str(exc)})
                else:
                    print(f"Error: {exc}", file=sys.stderr)
                return 1
            provider = cand

    if probe:
        # One live probe per (country, provider), capped so the sweep stays quick.
        all_servers, _ = fetch_all_servers(country=None, provider=provider)
        _codes, targets = latency.pick_country_probe_targets(
            all_servers, max_countries=12, max_probes=24
        )
        probes = _probe_relays(targets, max_per_provider=None)
        countries, provider_errors = list_all_countries(provider=provider, probes=probes)
    else:
        countries, provider_errors = list_all_countries(provider=provider)
    providers_queried = [provider] if provider else list(PROVIDERS.keys())
    if json_mode:
        _print_json(
            {
                "ok": True,
                "countries": countries,
                "providers_queried": providers_queried,
                "provider_errors": provider_errors,
            }
        )
        return 0

    if not countries:
        print("No countries with active OpenVPN servers were reported right now.")
        return 0
    if probe:
        print(f"{'Code':<6}{'Country':<24}{'Servers':>8}{'Ping':>9}  {'Fastest':<16}Cities")
        print("-" * 80)
        for row in countries:
            ping = f"{row['best_ping_ms']} ms" if row.get("best_ping_ms") else "--"
            best = row.get("best_provider") or ""
            print(
                f"{row['code']:<6}{row['name']:<24}{row['servers']:>8}{ping:>9}  "
                f"{best:<16}{_cities_text(row.get('cities'))}"
            )
        return 0
    print(f"{'Code':<6}{'Country':<24}{'Region':<22}{'Servers':>8}  Cities")
    print("-" * 80)
    for row in countries:
        print(
            f"{row['code']:<6}{row['name']:<24}{row['region']:<22}{row['servers']:>8}  "
            f"{_cities_text(row.get('cities'))}"
        )
    return 0


def _cities_text(cities: Any, limit: int = 3) -> str:
    """``"Seattle, Miami +2"``: the first few known cities of a country row."""
    names = [str(c) for c in (cities or []) if str(c or "").strip()]
    if not names:
        return "-"
    text = ", ".join(names[:limit])
    if len(names) > limit:
        text += f" +{len(names) - limit}"
    return text


# ---------------------------------------------------------------------------
# vpn (OpenVPN tunnel)
# ---------------------------------------------------------------------------


def _print_json(payload: Dict[str, Any]) -> None:
    json_contract.emit(payload)


def _vpn_status_payload(
    data: Dict[str, Any],
    default_country: str = "US",
    *,
    ok: Optional[bool] = None,
    include_start_flags: bool = False,
) -> Dict[str, Any]:
    running = bool(data.get("running"))
    country = str(
        data.get("target_country")
        or (data.get("country_code") if running else "")
        or default_country
        or "US"
    )
    resolved_ok = ok
    if resolved_ok is None:
        resolved_ok = True
    payload: Dict[str, Any] = {
        "ok": bool(resolved_ok),
        "running": running,
        "pid": data.get("pid"),
        "country": country,
        "country_name": country_name(country),
        "provider": str(data.get("provider") or ""),
        "provider_name": str(data.get("provider_name") or ""),
        "server": str(data.get("server") or ""),
        "remote": str(data.get("remote") or ""),
        "tunnel_state": str(data.get("tunnel_state") or ""),
        "hostname": str(data.get("hostname") or ""),
        "ip": str(data.get("ip") or ""),
        "city": str(data.get("city") or "") if running else "",
        "region": str(data.get("region") or "") if running else "",
        "server_city": str(data.get("server_city") or ""),
        "server_region": str(data.get("server_region") or ""),
        "egress": str(data.get("egress") or EGRESS_DOWN),
        "firewall": bool(data.get("firewall", False)),
        "dns": str(data.get("dns") or ""),
        "tunnel_if": str(data.get("tunnel_if") or ""),
        "connected_at": data.get("connected_at"),
        "ping_ms": data.get("ping_ms"),
        "measured_ping_ms": data.get("measured_ping_ms"),
        "requested_provider": str(data.get("requested_provider") or ""),
        "auto_provider": bool(
            data.get("auto_provider", not bool(data.get("requested_provider")))
        ),
        "speed_mbps": data.get("speed_mbps"),
        "bytes_in": int(data.get("bytes_in") or 0),
        "bytes_out": int(data.get("bytes_out") or 0),
        "helper_installed": bool(data.get("helper_installed", False)),
        "stop_reason": str(data.get("stop_reason") or ""),
        "stopped_at": data.get("stopped_at"),
        "servers": [
            {
                "ip": str(ep.get("ip") or ""),
                "port": int(ep.get("port") or 1194),
                "proto": str(ep.get("proto") or "udp"),
                "hostname": str(ep.get("hostname") or ""),
            }
            for ep in (data.get("servers") or [])
            if isinstance(ep, dict)
        ],
        # ``error`` carries real failures only; a note such as skipped
        # candidates rides in ``warning`` next to a tunnel that is fine.
        "error": data.get("error") or None,
        "error_code": data.get("error_code") or None,
        "warning": data.get("warning") or None,
    }
    payload.update(location_fields(payload))
    if include_start_flags:
        payload["started"] = bool(data.get("started", False))
        payload["already_running"] = bool(data.get("already_running", False))
    return payload


def _stop_local_proxy(stream: Optional[TextIO] = None) -> None:
    """Take the local HTTP proxy out of the way before a tunnel starts.

    The system-wide tunnel would otherwise leave macOS pointed at an HTTP proxy
    that is no longer reachable.
    """
    out = stream or sys.stdout
    print("Stopping the local HTTP proxy before the tunnel takes over ...", file=out)
    _cmd_stop(argparse.Namespace(timeout=STOP_TIMEOUT, _stream=out))
    try:
        status = disable_system_proxy()
    except SystemProxyError as exc:
        print(f"System proxy left unchanged ({exc}).", file=out)
    else:
        print(f"System proxy disabled for '{status['service']}'.", file=out)


def _server_places(servers: Sequence[Any], *, network: bool = True) -> Dict[str, str]:
    """``{ip: "City, Region"}`` for listed relays.

    Provider metadata wins; anything else comes from the relay location cache,
    with one bounded batch lookup for the rows on screen (never per row).
    """
    places: Dict[str, str] = {}
    unknown: List[str] = []
    for server in servers:
        ip = str(getattr(server, "ip", "") or "")
        place = format_location(getattr(server, "city", ""), getattr(server, "region", ""))
        if place:
            places[ip] = place
        elif ip:
            unknown.append(ip)
    if unknown:
        try:
            found = lookup_ip_locations(unknown, network=network)
        except Exception:
            found = {}
        for ip, loc in found.items():
            if loc.location:
                places[ip] = loc.location
    return places


def _vpn_table(servers: Sequence[Any]) -> None:
    places = _server_places(servers)
    print(
        f"{'#':<4}{'IP':<16}{'Hostname':<30}{'City / area':<24}"
        f"{'Score':>7}{'Speed':>12}{'Ping':>7}"
    )
    print("-" * 100)
    for index, server in enumerate(servers):
        ping = getattr(server, "ping", getattr(server, "ping_ms", 0))
        place = places.get(str(getattr(server, "ip", "") or ""), "") or "-"
        print(
            f"{index:<4}{server.ip:<16}{server.hostname:<30}{place[:23]:<24}{server.score:>7}"
            f"{server.speed_mbps:>9} Mbps{ping:>6} ms"
        )


def _remote_lines(result: Dict[str, Any]) -> None:
    for endpoint in result.get("servers") or []:
        print(
            f"             {endpoint.get('ip')}:{endpoint.get('port')} "
            f"{endpoint.get('proto')}"
        )


def _print_leak_protection(result: Dict[str, Any]) -> None:
    """Report the kill switch and the in-tunnel resolver, when they are known.

    Both keys are only present after a start (or a status check of a tunnel
    that ran one), so a state that carries neither prints nothing extra.
    """
    if "firewall" in result:
        print(f"Kill switch : {'ON' if result.get('firewall') else 'OFF'}")
    if result.get("dns"):
        print(f"DNS         : {result['dns']} (in tunnel)")


def _report_vpn(result: Dict[str, Any]) -> int:
    """Print a start/rotate result and pick the exit code."""
    target = result.get("target_country") or "US"
    running = bool(result.get("running"))
    print(
        f"Tunnel     : {'RUNNING' if running else 'STOPPED'}"
        + (f" (pid {result['pid']})" if result.get("pid") else "")
    )
    if not running:
        print(
            f"Reason     : {result.get('error') or 'OpenVPN left no running tunnel'}",
            file=sys.stderr,
        )
        print(f"Log        : {result.get('log_file')}", file=sys.stderr)
        return 1

    print(f"Profile    : {result.get('profile')}")
    print(f"Remotes    : {len(result.get('servers') or [])} {target} server(s)")
    _remote_lines(result)
    relay = _relay_line(result)
    if relay:
        print(f"Relay      : {relay}")

    if result.get("already_running"):
        print("             the tunnel was already running; nothing was restarted.")
        if result.get("warning"):
            print(f"             {result['warning']}", file=sys.stderr)
            _print_leak_protection(result)
            return 1
        print("Run './us-proxy vpn status' for a fresh egress check.")
        _print_leak_protection(result)
        return 0

    egress = result.get("egress")
    if target == "US":
        matched_label = "US"
        country_default = "United States"
        not_label = "NOT US"
    else:
        matched_label = target
        country_default = country_name(target)
        not_label = f"NOT {target}"
    if egress == EGRESS_US:
        place = format_location(
            result.get("city"), result.get("region"), result.get("country") or country_default
        )
        print(f"Egress     : {matched_label} - {result.get('ip')} ({place})")
        print(f"Location   : {_location_line(result, country_default)}")
        _print_leak_protection(result)
        print("Stop it with './us-proxy vpn stop'.")
        return 0
    if egress == EGRESS_NOT_US:
        print(
            f"Egress     : {not_label} - {result.get('ip')} "
            f"({result.get('country') or 'unknown'})",
            file=sys.stderr,
        )
        print("Pick another server set with './us-proxy vpn rotate'.", file=sys.stderr)
        return 1
    print(
        f"Egress     : UNVERIFIED ({result.get('error') or 'the lookup failed'})",
        file=sys.stderr,
    )
    print(f"Log        : {result.get('log_file')}", file=sys.stderr)
    return 1


def _relay_line(result: Dict[str, Any]) -> str:
    """``"RiseupVPN · Seattle, Washington"``: the relay's provider and place."""
    provider = str(result.get("provider_name") or result.get("provider") or "")
    place = format_location(result.get("server_city"), result.get("server_region"))
    return " · ".join(part for part in (provider, place) if part)


def _location_line(result: Dict[str, Any], country_default: str = "") -> str:
    """Where the tunnel exits, e.g. ``"Seattle, Washington, United States"``.

    The verified exit's city wins; the relay's advertised city stands in
    (marked ``(relay)``) when the exit lookup could not name one.
    """
    country = str(result.get("country") or country_default or "")
    if result.get("city") or result.get("region"):
        return format_location(result.get("city"), result.get("region"), country)
    relay_place = format_location(result.get("server_city"), result.get("server_region"))
    if relay_place:
        return f"{format_location(relay_place, country)} (relay)"
    return country or "-"


def _print_empty_vpn_country_hint(country: str) -> None:
    """Point a stuck non-US country at the Tor / proxy-pool fallbacks.

    Some countries (Singapore, for one) expose no OpenVPN relays in the primary
    VPNGate list.  Rather than leaving the user at a dead end, show the
    countries that are live and the two egress paths that do not need OpenVPN.
    """
    if country == "US":
        return
    try:
        rows = list_available_countries()
    except Exception:
        rows = []
    if rows:
        active = ", ".join(f"{row['code']} ({row['servers']})" for row in rows[:10])
        print(f"Active VPNGate countries right now: {active}")
    print(
        f"To route through {country} ({country_name(country)}) right now without "
        "OpenVPN relays, use Tor or the HTTP proxy pool:"
    )
    print(f"  ./us-proxy tor start --country {country}")
    print(
        f"  ./us-proxy start --daemon --country {country} --port 10888 "
        "&& ./us-proxy mac on"
    )


def _cmd_vpn_providers(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    rows = list_providers()
    if json_mode:
        _print_json({"ok": True, "providers": rows})
        return 0
    print(f"{'ID':<16}{'Name':<16}{'Servers':>9}{'Countries':>11}  {'Status'}")
    print("-" * 64)
    for row in rows:
        status = "OK" if row["available"] else f"ERROR ({row['error']})"
        print(
            f"{row['id']:<16}{row['name']:<16}{row['server_count']:>9}"
            f"{row['country_count']:>11}  {status}"
        )
    return 0


def _cmd_vpn_speedtest(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    result = VpnBackend().speedtest()
    if json_mode:
        _print_json(result)
        return 0 if result.get("ok") else 1
    if not result.get("ok"):
        print(f"Speedtest failed: {result.get('error')}", file=sys.stderr)
        return 1
    print(
        f"Egress   : {result.get('ip')} ({result.get('country_code')})\n"
        f"Latency  : {result.get('latency_ms')} ms\n"
        f"Download : {result.get('download_mbps')} Mbps"
    )
    return 0


def _helper_error_payload(error: str, *, inspect: bool = False) -> Dict[str, Any]:
    """A failed helper command's answer.

    With ``inspect`` the helper's actual state is reported next to the error:
    an install whose sudoers step failed (``/etc/sudoers.d`` read-only, say)
    has already put the helper binary in place, and the app should offer the
    repair rather than believe nothing is installed.
    """
    payload: Dict[str, Any] = {
        "ok": False,
        "installed": False,
        "up_to_date": False,
        "version": "",
        "helper_path": privileged_helper.HELPER_PATH,
        "sudoers_path": privileged_helper.SUDOERS_PATH,
        "error": error,
    }
    if inspect:
        try:
            status = privileged_helper.helper_status()
        except Exception:
            status = {}
        for key in ("installed", "up_to_date", "version"):
            if key in status:
                payload[key] = status[key]
    return payload


def _print_helper_status(status: Dict[str, Any], *, action: str = "status") -> None:
    if status.get("installed") and status.get("up_to_date"):
        state = f"INSTALLED (version {status.get('version')}, passwordless ready)"
    elif status.get("installed"):
        state = f"NEEDS UPDATE ({status.get('error') or 'outdated'})"
    else:
        state = "NOT INSTALLED"
    if action == "install" and status.get("installed"):
        print(f"Privileged helper installed at {status.get('helper_path')}.")
    elif action == "uninstall" and not status.get("installed"):
        print("Privileged helper uninstalled.")
    print(f"Helper  : {state}")
    print(f"Binary  : {status.get('helper_path')}")
    print(f"Sudoers : {status.get('sudoers_path')}")
    if status.get("error"):
        print(f"Detail  : {status['error']}", file=sys.stderr)


def _cmd_vpn_helper_status(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    status = privileged_helper.helper_status()
    if json_mode:
        _print_json(status)
        return 0
    _print_helper_status(status, action="status")
    return 0


def _cmd_vpn_helper_install(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    if sys.platform != "darwin":
        msg = "'vpn helper install' is only supported on macOS."
        if json_mode:
            _print_json(_helper_error_payload(msg))
        else:
            print(msg, file=sys.stderr)
        return 1
    try:
        status = privileged_helper.install()
    except privileged_helper.PrivilegedHelperError as exc:
        if json_mode:
            _print_json(_helper_error_payload(str(exc), inspect=True))
        else:
            print(f"Could not install privileged helper: {exc}", file=sys.stderr)
        return 1
    ok = bool(status.get("installed") and status.get("up_to_date"))
    if json_mode:
        payload = dict(status)
        payload["ok"] = ok
        _print_json(payload)
        return 0 if ok else 1
    _print_helper_status(status, action="install")
    return 0 if ok else 1


def _cmd_vpn_helper_uninstall(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    if sys.platform != "darwin":
        msg = "'vpn helper uninstall' is only supported on macOS."
        if json_mode:
            _print_json(_helper_error_payload(msg))
        else:
            print(msg, file=sys.stderr)
        return 1
    try:
        status = privileged_helper.uninstall()
    except privileged_helper.PrivilegedHelperError as exc:
        if json_mode:
            _print_json(_helper_error_payload(str(exc), inspect=True))
        else:
            print(f"Could not uninstall privileged helper: {exc}", file=sys.stderr)
        return 1
    if json_mode:
        _print_json(status)
        return 0
    _print_helper_status(status, action="uninstall")
    return 0


#: The real prober, kept to tell a live ``--probe`` from a test that patched
#: ``latency.probe_server_latency`` (the same idea as ``osascript_runner``).
_LIVE_PROBER = latency.probe_server_latency


def _probe_relays(servers: Any, **kwargs: Any) -> Dict[Any, Any]:
    """``latency.probe_servers`` for a ``--probe`` listing.

    Every app refresh is a fresh process, so the live path seeds the shared
    cache from disk (relays measured by the last call inside the cache TTL
    are not probed again), caps the whole probe at ``LIVE_PROBE_MAX_WAIT``
    and saves the fresh results.  A patched prober keeps a test off disk.
    """
    if latency.probe_server_latency is not _LIVE_PROBER:
        return latency.probe_servers(servers, **kwargs)
    latency.load_disk_cache()
    kwargs.setdefault("cache", latency.DEFAULT_CACHE)
    kwargs.setdefault("max_wait", LIVE_PROBE_MAX_WAIT)
    probes = latency.probe_servers(servers, **kwargs)
    latency.save_disk_cache()
    return probes


def _cmd_vpn_list(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    raw_provider = getattr(args, "provider", None)
    try:
        country = normalize_country(getattr(args, "country", None) or "US")
    except ValueError as exc:
        if json_mode:
            _print_json({"ok": False, "error": str(exc)})
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1

    provider: Optional[str] = None
    if raw_provider is not None and str(raw_provider).strip():
        cand = str(raw_provider).strip().lower()
        if cand == "auto":
            cand = "all"
        if cand != "all":
            try:
                get_provider(cand)
            except VpnProviderError as exc:
                if json_mode:
                    _print_json({"ok": False, "error": str(exc)})
                else:
                    print(f"Error: {exc}", file=sys.stderr)
                return 1
            provider = cand

    raw_limit = getattr(args, "limit", None)
    if getattr(args, "probe", False):
        return _vpn_list_probed(country, provider, raw_limit, json_mode)
    if json_mode:
        limit = max(1, int(raw_limit)) if raw_limit is not None else None
        servers, provider_errors = fetch_all_servers(
            country=country, provider=provider, limit=limit
        )
        if not servers and provider_errors and (
            provider is not None or len(provider_errors) == len(PROVIDERS)
        ):
            err_msg = "; ".join(f"{k}: {v}" for k, v in provider_errors.items())
            _print_json({"ok": False, "country": country, "country_name": country_name(country), "servers": [], "error": err_msg})
            return 1
        # One bounded batch lookup names the cities VPNGate rows leave blank.
        try:
            enrich_locations(servers, network=True)
        except Exception:
            pass
        _print_json(
            {
                "ok": True,
                "country": country,
                "country_name": country_name(country),
                "servers": [s.to_dict() for s in servers],
            }
        )
        return 0

    limit_val = max(1, int(raw_limit)) if raw_limit is not None else 10
    if provider is not None:
        backend = VpnBackend(country=country, provider=provider)
    else:
        backend = VpnBackend() if country == "US" else VpnBackend(country=country)
    try:
        servers = backend.list_servers(limit_val)
    except (VpnGateError, VpnBackendError, VpnProviderError) as exc:
        print(f"Could not load VPNGate servers: {exc}", file=sys.stderr)
        return 1

    if not servers:
        if country == "US":
            print("No US VPNGate servers available right now.")
        else:
            print(
                f"No {country} ({country_name(country)}) VPNGate servers "
                "available right now."
            )
            _print_empty_vpn_country_hint(country)
        return 1

    _vpn_table(servers)
    return 0


def _vpn_list_probed(
    country: str, provider: Optional[str], raw_limit: Optional[int], json_mode: bool
) -> int:
    """``vpn list --probe``: measure relays live and rank them lowest latency first."""
    servers, provider_errors = fetch_all_servers(country=country, provider=provider)
    if not servers and provider_errors and (
        provider is not None or len(provider_errors) == len(PROVIDERS)
    ):
        err_msg = "; ".join(f"{k}: {v}" for k, v in provider_errors.items())
        if json_mode:
            _print_json({"ok": False, "country": country, "country_name": country_name(country), "servers": [], "providers": [], "error": err_msg})
        else:
            print(f"Could not load servers: {err_msg}", file=sys.stderr)
        return 1
    probes = _probe_relays(servers)
    ranked = latency.rank_servers_by_latency(
        servers, probes=probes, provider_explicit=provider is not None
    )
    if raw_limit is not None:
        ranked = ranked[: max(1, int(raw_limit))]
    elif not json_mode:
        ranked = ranked[:10]
    try:
        enrich_locations(ranked, network=True)
    except Exception:
        pass
    summary = latency.summarize_country_providers(servers, probes=probes)
    rows = [latency.enrich_server_dict(s, probes) for s in ranked]
    if json_mode:
        _print_json(
            {
                "ok": True,
                "country": country,
                "country_name": country_name(country),
                "providers": summary,
                "best_provider": summary[0]["id"] if summary else None,
                "servers": rows,
                "provider_errors": provider_errors,
            }
        )
        return 0
    if not rows:
        print(f"No {country} ({country_name(country)}) servers available right now.")
        return 1
    print("Providers (fastest first): " + ", ".join(
        f"{p['name']} {p['best_ping_ms']} ms" if p.get("best_ping_ms") else f"{p['name']} --"
        for p in summary
    ))
    print(f"{'#':<4}{'Provider':<16}{'IP':<18}{'City / area':<24}{'Proto':<7}{'Ping':>8}")
    print("-" * 77)
    for idx, row in enumerate(rows):
        ping = f"{row['ping_ms']} ms" if row.get("ping_ms") else "--"
        endpoint = f"{str(row.get('proto') or 'udp').upper()}"
        place = str(row.get("location") or row.get("city") or "-")[:23]
        print(
            f"{idx:<4}{row.get('provider_name', ''):<16}{row.get('ip', ''):<18}"
            f"{place:<24}{endpoint:<7}{ping:>8}"
        )
    return 0


def _require_macos(action: str, *, json_mode: bool = False) -> bool:
    """Return True on macOS; otherwise explain that ``action`` needs it."""
    if sys.platform == "darwin":
        return True
    msg = (
        f"'{action}' is only implemented for macOS: it needs osascript, "
        "networksetup and pfctl. Use 'vpngate share' to put the tunnel on "
        "another device instead."
    )
    if json_mode:
        _print_json({"ok": False, "running": False, "error": msg})
    else:
        print(msg, file=sys.stderr)
    return False


def _vpn_error_code(exc: BaseException) -> Optional[str]:
    """A stable ``error_code`` for a start/rotate/stop failure, or ``None``."""
    if isinstance(exc, VpnStartCancelled):
        return ERROR_START_CANCELLED
    if isinstance(exc, VpnLockBusy):
        return ERROR_LOCK_BUSY
    if isinstance(exc, OpenVpnNotFoundError):
        return ERROR_OPENVPN_NOT_FOUND
    return None


def _vpn_start_ok(result: Dict[str, Any]) -> bool:
    """Whether a start/rotate got the tunnel it asked for.

    Decided by the tunnel alone: a skipped-candidate ``warning`` next to a
    verified tunnel is not a failure, while a start refused because another
    country's tunnel is up (``error_code``) is one even though a tunnel runs.
    """
    return (
        bool(result.get("running"))
        and not result.get("error_code")
        and (
            bool(result.get("already_running"))
            or result.get("egress") == EGRESS_US
        )
    )


def _cmd_vpn_start(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    if not _require_macos("vpn start", json_mode=json_mode):
        return 1
    try:
        country = normalize_country(getattr(args, "country", None) or "US")
    except ValueError as exc:
        if json_mode:
            _print_json(
                {
                    "ok": False,
                    "running": False,
                    "started": False,
                    "already_running": False,
                    "error": str(exc),
                }
            )
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1

    raw_provider = getattr(args, "provider", None)
    provider: Optional[str] = None
    if raw_provider is not None and str(raw_provider).strip():
        cand = str(raw_provider).strip().lower()
        if cand == "auto":
            cand = "all"
        if cand != "all":
            try:
                get_provider(cand)
            except VpnProviderError as exc:
                if json_mode:
                    _print_json(
                        {
                            "ok": False,
                            "running": False,
                            "started": False,
                            "already_running": False,
                            "error": str(exc),
                        }
                    )
                else:
                    print(f"Error: {exc}", file=sys.stderr)
                return 1
        provider = cand
    elif json_mode:
        provider = "all"

    _stop_local_proxy(stream=sys.stderr if json_mode else None)
    killswitch = not getattr(args, "no_killswitch", False)
    backend_kwargs: Dict[str, Any] = {"killswitch": killswitch}
    if country != "US":
        backend_kwargs["country"] = country
    if provider is not None:
        backend_kwargs["provider"] = provider
    backend = VpnBackend(**backend_kwargs)

    start_kwargs: Dict[str, Any] = {"index": args.index, "count": args.servers}
    if getattr(args, "server_id", None):
        start_kwargs["server_id"] = args.server_id
    if getattr(args, "switch", False):
        start_kwargs["switch"] = True

    try:
        result = backend.start(**start_kwargs)
    except (VpnBackendError, VpnGateError, OpenVpnNotFoundError, VpnProviderError) as exc:
        if json_mode:
            _print_json(
                {
                    "ok": False,
                    "running": False,
                    "started": False,
                    "already_running": False,
                    "error": str(exc),
                    "error_code": _vpn_error_code(exc),
                }
            )
        else:
            print(f"Could not start the tunnel: {exc}", file=sys.stderr)
            if country != "US" and "found 0 candidate" in str(exc):
                _print_empty_vpn_country_hint(country)
        return 1

    if json_mode:
        ok = _vpn_start_ok(result)
        _print_json(
            _vpn_status_payload(
                result, country, ok=ok, include_start_flags=True
            )
        )
        return 0 if ok else 1

    return _report_vpn(result)


def _vpn_stop_status(backend: Any) -> Optional[Dict[str, Any]]:
    """``vpn status --no-egress --json`` as the stop left it, or ``None``.

    Embedded in ``vpn stop --json`` so a client does not have to start a
    second interpreter just to read the state the stop already knows.
    """
    try:
        data = backend.status(check_egress=False)
        if not isinstance(data, dict):
            return None
        payload = _vpn_status_payload(data, "US", ok=True)
        json.dumps(payload)
    except Exception:
        return None
    return payload


def _cmd_vpn_stop(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    if not _require_macos("vpn stop", json_mode=json_mode):
        return 1
    backend = VpnBackend()
    try:
        was_running = backend.stop()
    except VpnBackendError as exc:
        if json_mode:
            state = backend.read_state()
            payload: Dict[str, Any] = {
                "ok": False,
                "stopped": False,
                "was_running": False,
                "firewall": bool(state.get("firewall", False)),
                "stop_reason": str(state.get("stop_reason") or ""),
                "stopped_at": state.get("stopped_at"),
                "error": str(exc),
            }
            error_code = _vpn_error_code(exc)
            if error_code:
                payload["error_code"] = error_code
            status = _vpn_stop_status(backend)
            if status is not None:
                payload["status"] = status
            _print_json(payload)
        else:
            print(f"Could not stop the tunnel: {exc}", file=sys.stderr)
        return 1
    if json_mode:
        state = backend.read_state()
        payload = {
            "ok": True,
            "stopped": True,
            "was_running": bool(was_running),
            "firewall": bool(state.get("firewall", False)),
            "stop_reason": str(state.get("stop_reason") or ""),
            "stopped_at": state.get("stopped_at"),
            "error": None,
        }
        status = _vpn_stop_status(backend)
        if status is not None:
            payload["status"] = status
        _print_json(payload)
        return 0
    print("Tunnel stopped." if was_running else "Tunnel was not running.")
    return 0


def _cmd_vpn_status(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    try:
        country = normalize_country(getattr(args, "country", None) or "US")
    except ValueError as exc:
        if json_mode:
            _print_json({"ok": False, "running": False, "error": str(exc)})
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1
    backend = VpnBackend() if country == "US" else VpnBackend(country=country)
    no_egress = bool(getattr(args, "no_egress", False))
    try:
        status = backend.status(check_egress=False) if no_egress else backend.status()
    except VpnBackendError as exc:
        if json_mode:
            _print_json({"ok": False, "running": False, "error": str(exc)})
        else:
            print(f"Could not read the tunnel status: {exc}", file=sys.stderr)
        return 1

    if json_mode:
        _print_json(_vpn_status_payload(status, country, ok=True))
        return 0

    target = status.get("target_country") or country or "US"
    print("us-proxy vpn status")
    print("=" * 18)
    if status.get("running"):
        print(f"Tunnel      : RUNNING (pid {status.get('pid')})")
        remote = status.get("remote") or ""
        if remote:
            print(f"Server      : {remote}")
        else:
            print(f"Server      : {status.get('server') or '-'} (configured)")
        relay = _relay_line(status)
        if relay:
            print(f"Relay       : {relay}")
        egress = status.get("egress")
        if egress == EGRESS_US:
            place = format_location(
                status.get("city"),
                status.get("region"),
                status.get("country") or country_name(target),
            )
            print(f"Egress      : {target} - {status.get('ip')} ({place})")
            print(f"Location    : {_location_line(status, country_name(target))}")
        elif egress == EGRESS_NOT_US:
            print(
                f"Egress      : NOT {target} - {status.get('ip')} "
                f"({status.get('country') or 'unknown'})"
            )
        else:
            print(f"Egress      : UNKNOWN ({status.get('error') or 'lookup failed'})")
            print(f"Location    : {_location_line(status, country_name(target))}")
    else:
        print("Tunnel      : STOPPED")
        print("Egress      : - (no tunnel)")
    _print_leak_protection(status)
    print(f"Profile     : {status.get('profile')}")
    print(f"Log         : {status.get('log_file')}")
    return 0


def _cmd_vpn_rotate(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    if not _require_macos("vpn rotate", json_mode=json_mode):
        return 1
    raw_country = getattr(args, "country", None)
    try:
        country = normalize_country(raw_country or "US")
    except ValueError as exc:
        if json_mode:
            _print_json(
                {
                    "ok": False,
                    "running": False,
                    "started": False,
                    "already_running": False,
                    "error": str(exc),
                }
            )
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1

    raw_provider = getattr(args, "provider", None)
    provider: Optional[str] = None
    if raw_provider is not None and str(raw_provider).strip():
        cand = str(raw_provider).strip().lower()
        if cand == "auto":
            cand = "all"
        if cand != "all":
            try:
                get_provider(cand)
            except VpnProviderError as exc:
                if json_mode:
                    _print_json(
                        {
                            "ok": False,
                            "running": False,
                            "started": False,
                            "already_running": False,
                            "error": str(exc),
                        }
                    )
                else:
                    print(f"Error: {exc}", file=sys.stderr)
                return 1
        provider = cand
    elif json_mode:
        provider = "all"

    killswitch = not getattr(args, "no_killswitch", False)
    backend_kwargs: Dict[str, Any] = {}
    if not killswitch:
        backend_kwargs["killswitch"] = False
    if country != "US":
        backend_kwargs["country"] = country
    if provider is not None:
        backend_kwargs["provider"] = provider
    backend = VpnBackend(**backend_kwargs)

    index = args.index
    if index is None:
        archived = backend.read_state()
        raw_prev = archived.get("target_country") or "US"
        try:
            prev_country = normalize_country(raw_prev)
        except ValueError:
            prev_country = "US"
        if raw_country is not None and country != prev_country:
            index = 0
        else:
            try:
                count = int(archived.get("count") or args.servers)
                index = int(archived.get("index", 0)) + count
            except (TypeError, ValueError):
                index = 0
    try:
        if raw_country is not None:
            result = backend.rotate(
                index_next=max(0, index), count=args.servers, country=country
            )
        else:
            result = backend.rotate(index_next=max(0, index), count=args.servers)
    except (VpnBackendError, VpnGateError, OpenVpnNotFoundError, VpnProviderError) as exc:
        if json_mode:
            _print_json(
                {
                    "ok": False,
                    "running": False,
                    "started": False,
                    "already_running": False,
                    "error": str(exc),
                    "error_code": _vpn_error_code(exc),
                }
            )
        else:
            print(f"Could not rotate the tunnel: {exc}", file=sys.stderr)
        return 1

    if json_mode:
        ok = _vpn_start_ok(result)
        _print_json(
            _vpn_status_payload(
                result, country, ok=ok, include_start_flags=True
            )
        )
        return 0 if ok else 1

    return _report_vpn(result)


# ---------------------------------------------------------------------------
# macOS system proxy
# ---------------------------------------------------------------------------


def _cmd_mac_on(args: argparse.Namespace) -> int:
    host = args.host
    port = args.port
    if args.host == DEFAULT_HOST and args.port == DEFAULT_PORT:
        state = _running_state()
        if state is not None:
            host = _client_host(state.get("host"))
            try:
                port = int(state["port"])
            except (KeyError, TypeError, ValueError):
                port = args.port
    try:
        status = enable_system_proxy(host=host, port=port, service=args.service)
    except SystemProxyError as exc:
        print(f"Could not enable the system proxy: {exc}", file=sys.stderr)
        return 1
    print(f"System proxy enabled for '{status['service']}' -> {host}:{port}")
    print("Turn it off with './us-proxy mac off'.")
    return 0


def _cmd_mac_off(args: argparse.Namespace) -> int:
    try:
        status = disable_system_proxy(service=args.service)
    except SystemProxyError as exc:
        print(f"Could not disable the system proxy: {exc}", file=sys.stderr)
        return 1
    print(f"System proxy disabled for '{status['service']}'.")
    return 0


def _cmd_mac_status(args: argparse.Namespace) -> int:
    try:
        status = get_system_proxy_status(service=args.service)
    except SystemProxyError as exc:
        print(f"Could not read the system proxy: {exc}", file=sys.stderr)
        return 1

    print(f"Network service: {status['service']}")
    for label, key in (("HTTP", "web"), ("HTTPS", "secure_web")):
        entry = status.get(key) or {}
        state = "ON" if entry.get("enabled") else "OFF"
        server = entry.get("server") or "-"
        port = entry.get("port") or "-"
        print(f"  {label:<6}{state:<4} {server}:{port}")
    return 0


# ---------------------------------------------------------------------------
# tor
# ---------------------------------------------------------------------------


def _cmd_tor_start(args: argparse.Namespace) -> int:
    country = _resolve_country(getattr(args, "country", None), "US")
    if country is None:
        return 1
    backend = TorBackend() if country == "US" else TorBackend(country=country)
    print(
        f"Starting Tor restricted to {country} exit nodes "
        f"(SOCKS port {backend.socks_port}) ..."
    )
    try:
        status = backend.start(timeout=args.timeout)
    except TorError as exc:
        print(f"Could not start Tor: {exc}", file=sys.stderr)
        return 1
    print(f"Tor is running (pid {status.pid}) on {backend.proxy_url}")
    return 0


def _cmd_tor_stop(args: argparse.Namespace) -> int:
    backend = TorBackend()
    try:
        stopped = backend.stop()
    except TorError as exc:
        print(f"Could not stop Tor: {exc}", file=sys.stderr)
        return 1
    print("Tor stopped." if stopped else "Tor was not running.")
    return 0


def _cmd_tor_status(args: argparse.Namespace) -> int:
    backend = TorBackend()
    try:
        status: TorStatus = backend.status()
    except TorError as exc:
        print(f"Could not read Tor status: {exc}", file=sys.stderr)
        return 1

    if status.running:
        print(f"Tor: RUNNING (pid {status.pid}) on {backend.proxy_url}")
    else:
        print("Tor: STOPPED")
    print(f"Data directory: {status.data_dir}")
    return 0


# ---------------------------------------------------------------------------
# argument parsing
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="us-proxy",
        description=(
            "Route traffic through a free United States egress using a local "
            "HTTP forward proxy (Tor, a validated public proxy pool, or VPNGate)."
        ),
        epilog=(
            "Examples:\n"
            "  ./us-proxy start                 start the local proxy on 127.0.0.1:8080\n"
            "  ./us-proxy start --daemon        run it in the background\n"
            "  ./us-proxy status                show local, direct and proxied egress\n"
            "  ./us-proxy countries             list the selectable egress countries\n"
            "  ./us-proxy mac on                point macOS HTTP/HTTPS proxies at it\n"
            "  ./us-proxy vpngate export        save a free US OpenVPN profile\n"
            "  ./us-proxy vpngate share         serve a profile for a phone/PC + QR\n"
            "  ./us-proxy vpn start             open a US OpenVPN tunnel (admin prompt)\n"
            "  ./us-proxy --profile work start  start with a saved profile's settings\n"
            "  ./us-proxy config init           write a commented config file\n"
            "  ./us-proxy completion zsh        print a shell completion script\n"
            "\n"
            "Unset options fall back to US_PROXY_* environment variables, the active\n"
            "profile, then the config file (see './us-proxy config path').\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version", action="version", version=f"us-proxy {__version__}"
    )
    from . import config as user_config

    user_config.add_global_arguments(parser)
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    # start -----------------------------------------------------------------
    start = subparsers.add_parser("start", help="start the local US forward proxy")
    start.add_argument(
        "--host", default=DEFAULT_HOST, help="listen address (default: %(default)s)"
    )
    start.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="listen port (default: %(default)s)",
    )
    start.add_argument(
        "--mode",
        choices=sorted(MODES),
        default="auto",
        help="upstream strategy (default: %(default)s)",
    )
    start.add_argument("--daemon", action="store_true", help="run in the background")
    start.add_argument(
        "--pool-size",
        type=int,
        default=10,
        help="number of verified pool proxies to keep (default: %(default)s)",
    )
    start.add_argument(
        "--socks-port",
        type=int,
        default=None,
        help="optional SOCKS5 listener port on the same host (e.g. 1080)",
    )
    start.add_argument(
        "--rules",
        default=None,
        help="path to a split-tunnel routing rules file",
    )
    start.add_argument(
        "--auth",
        default=None,
        help="require HTTP Basic / SOCKS5 auth as USER:PASS (or US_PROXY_AUTH env; "
        "visible in ps, prefer --auth-file)",
    )
    start.add_argument(
        "--auth-file",
        default=None,
        metavar="PATH",
        help="read USER:PASS from a file (mode 0600 recommended)",
    )
    start.add_argument(
        "--allow-lan-destinations",
        action="store_true",
        help="let clients on other hosts reach private (RFC 1918 / CGNAT) destinations "
        "and this host's own addresses through the proxy; loopback and link-local "
        "destinations stay refused for them",
    )
    start.add_argument(
        "--public-pac",
        action="store_true",
        help="serve /proxy.pac to clients on other hosts without credentials",
    )
    start.add_argument(
        "--max-connections",
        type=int,
        default=MAX_CONNECTIONS,
        help="concurrent client connections before new ones get a 503 (default: %(default)s)",
    )
    start.add_argument(
        "--max-connections-per-peer",
        type=int,
        default=MAX_CONNECTIONS_PER_PEER,
        help="concurrent connections from one remote client address before new ones get a "
        "503; clients on this host are only bound by --max-connections (default: %(default)s)",
    )
    start.add_argument(
        "--idle-timeout",
        type=float,
        default=IDLE_TIMEOUT,
        help="close tunnels idle in both directions for this many seconds; 0 disables "
        "(default: %(default)s)",
    )
    _add_country_argument(start)
    start.set_defaults(func=_cmd_start)

    # stop ------------------------------------------------------------------
    stop = subparsers.add_parser("stop", help="stop the background proxy")
    stop.add_argument(
        "--timeout",
        type=float,
        default=STOP_TIMEOUT,
        help="seconds before SIGKILL (default: %(default)s)",
    )
    stop.set_defaults(func=_cmd_stop)

    # status ----------------------------------------------------------------
    status = subparsers.add_parser(
        "status", help="show proxy, egress and system proxy status"
    )
    _add_country_argument(status)
    status.set_defaults(func=_cmd_status)

    # test ------------------------------------------------------------------
    test = subparsers.add_parser(
        "test", help="test connectivity through the local proxy"
    )
    test.add_argument(
        "--proxy",
        default=None,
        help="proxy URL to test (default: the running proxy, else http://127.0.0.1:8080)",
    )
    _add_country_argument(test)
    test.set_defaults(func=_cmd_test)

    # countries -------------------------------------------------------------
    countries = subparsers.add_parser(
        "countries", help="list the selectable egress countries"
    )
    countries.add_argument(
        "--live",
        action="store_true",
        help="also query VPNGate for countries with active servers",
    )
    countries.set_defaults(func=_cmd_countries)

    # pool ------------------------------------------------------------------
    pool = subparsers.add_parser("pool", help="refresh or list the free US proxy pool")
    pool_sub = pool.add_subparsers(dest="pool_command", metavar="<subcommand>")
    pool_list = pool_sub.add_parser("list", help="scrape and list verified US proxies")
    pool_list.add_argument(
        "--limit",
        type=int,
        default=10,
        help="maximum proxies to keep (default: %(default)s)",
    )
    _add_country_argument(pool_list)
    pool_list.set_defaults(func=_cmd_pool_list)
    pool_refresh = pool_sub.add_parser(
        "refresh", help="refresh the pool and show the result"
    )
    pool_refresh.add_argument(
        "--limit",
        type=int,
        default=10,
        help="maximum proxies to keep (default: %(default)s)",
    )
    _add_country_argument(pool_refresh)
    pool_refresh.set_defaults(func=_cmd_pool_refresh)

    # vpngate ---------------------------------------------------------------
    vpngate = subparsers.add_parser(
        "vpngate", help="browse or export free US VPNGate profiles"
    )
    vpngate_sub = vpngate.add_subparsers(dest="vpngate_command", metavar="<subcommand>")
    vpngate_list = vpngate_sub.add_parser("list", help="list top US OpenVPN servers")
    vpngate_list.add_argument(
        "--limit", type=int, default=10, help="number of servers (default: %(default)s)"
    )
    _add_country_argument(vpngate_list)
    vpngate_list.set_defaults(func=_cmd_vpngate_list)
    vpngate_export = vpngate_sub.add_parser(
        "export", help="save a US server's .ovpn profile"
    )
    vpngate_export.add_argument(
        "--index",
        type=int,
        default=0,
        help="server index from 'vpngate list' (default: %(default)s)",
    )
    vpngate_export.add_argument(
        "--output", default="us-vpn.ovpn", help="output file (default: %(default)s)"
    )
    vpngate_export.add_argument(
        "--embed-credentials",
        action="store_true",
        help="embed the shared VPNGate login (vpn/vpn) so no prompt appears",
    )
    _add_country_argument(vpngate_export)
    vpngate_export.set_defaults(func=_cmd_vpngate_export)
    vpngate_share = vpngate_sub.add_parser(
        "share",
        help="serve a profile on the LAN (with a QR code) for a phone or PC",
    )
    vpngate_share.add_argument(
        "--index",
        type=int,
        default=0,
        help="server index from 'vpngate list' (default: %(default)s)",
    )
    vpngate_share.add_argument(
        "--host",
        default=None,
        help="interface to bind (default: the detected LAN address; 0.0.0.0 for all interfaces)",
    )
    vpngate_share.add_argument(
        "--port",
        type=int,
        default=0,
        help="listen port (default: any free port)",
    )
    vpngate_share.add_argument(
        "--output",
        default=None,
        help="file to serve (default: ~/.us-proxy/share/<country>-vpn.ovpn)",
    )
    vpngate_share.add_argument(
        "--once", action="store_true", help="stop after one download"
    )
    vpngate_share.add_argument(
        "--timeout",
        type=float,
        default=0.0,
        help="stop after N seconds (default: until Ctrl-C)",
    )
    vpngate_share.add_argument(
        "--no-qr", action="store_true", help="do not draw a QR code"
    )
    _add_country_argument(vpngate_share)
    vpngate_share.set_defaults(func=_cmd_vpngate_share)
    vpngate_countries = vpngate_sub.add_parser(
        "countries", help="list VPNGate countries with active servers"
    )
    vpngate_countries.set_defaults(func=_cmd_vpngate_countries)

    # vpn -------------------------------------------------------------------
    vpn = subparsers.add_parser(
        "vpn", help="route all traffic through a free OpenVPN tunnel"
    )
    vpn_sub = vpn.add_subparsers(dest="vpn_command", metavar="<subcommand>")
    vpn_providers = vpn_sub.add_parser(
        "providers", help="list available OpenVPN providers and their status"
    )
    vpn_providers.add_argument(
        "--json", action="store_true", help="output machine-readable JSON"
    )
    vpn_providers.set_defaults(func=_cmd_vpn_providers)

    vpn_list = vpn_sub.add_parser("list", help="list candidate OpenVPN servers")
    vpn_list.add_argument(
        "--limit",
        type=int,
        default=None,
        help="number of servers (default: 10 in text mode, all in --json mode)",
    )
    vpn_list.add_argument(
        "--provider",
        default=None,
        help="filter to one provider id (vpngate, vpngate-mirror, riseup, coopvpn, vpnbook, or auto)",
    )
    vpn_list.add_argument(
        "--probe",
        action="store_true",
        help="measure relay latency live and sort servers fastest first",
    )
    vpn_list.add_argument(
        "--json", action="store_true", help="output machine-readable JSON"
    )
    _add_country_argument(vpn_list)
    vpn_list.set_defaults(func=_cmd_vpn_list)

    vpn_start = vpn_sub.add_parser(
        "start", help="build a merged profile and start the tunnel"
    )
    vpn_start.add_argument(
        "--servers",
        type=int,
        default=8,
        help="servers to merge for failover (default: %(default)s)",
    )
    vpn_start.add_argument(
        "--index",
        type=int,
        default=0,
        help="first server index from 'vpn list' (default: %(default)s)",
    )
    vpn_start.add_argument(
        "--provider",
        default=None,
        help="provider id (vpngate, vpngate-mirror, riseup, coopvpn, vpnbook), or auto for the fastest",
    )
    vpn_start.add_argument(
        "--server-id",
        default=None,
        help="connect to a specific server id from 'vpn list --json'",
    )
    vpn_start.add_argument(
        "--switch",
        action="store_true",
        help="stop an existing tunnel cleanly before starting the new one",
    )
    vpn_start.add_argument(
        "--no-killswitch",
        action="store_true",
        help="skip the pf kill switch; DNS still resolves through the tunnel",
    )
    vpn_start.add_argument(
        "--json", action="store_true", help="output machine-readable JSON"
    )
    _add_country_argument(vpn_start)
    vpn_start.set_defaults(func=_cmd_vpn_start)

    vpn_stop = vpn_sub.add_parser("stop", help="stop the tunnel")
    vpn_stop.add_argument(
        "--json", action="store_true", help="output machine-readable JSON"
    )
    vpn_stop.set_defaults(func=_cmd_vpn_stop)

    vpn_status = vpn_sub.add_parser(
        "status", help="show tunnel state and egress country"
    )
    vpn_status.add_argument(
        "--no-egress",
        action="store_true",
        help="skip the live egress IP lookup",
    )
    vpn_status.add_argument(
        "--json", action="store_true", help="output machine-readable JSON"
    )
    _add_country_argument(vpn_status)
    vpn_status.set_defaults(func=_cmd_vpn_status)

    vpn_rotate = vpn_sub.add_parser(
        "rotate", help="stop the tunnel and start it on the next servers"
    )
    vpn_rotate.add_argument(
        "--servers",
        type=int,
        default=8,
        help="servers to merge for failover (default: %(default)s)",
    )
    vpn_rotate.add_argument(
        "--index",
        type=int,
        default=None,
        help="server index to switch to (default: the next set)",
    )
    vpn_rotate.add_argument(
        "--provider",
        default=None,
        help="provider id (vpngate, vpngate-mirror, riseup, coopvpn, vpnbook), or auto for the fastest",
    )
    vpn_rotate.add_argument(
        "--no-killswitch",
        action="store_true",
        help="skip the pf kill switch; DNS still resolves through the tunnel",
    )
    vpn_rotate.add_argument(
        "--json", action="store_true", help="output machine-readable JSON"
    )
    _add_country_argument(vpn_rotate)
    vpn_rotate.set_defaults(func=_cmd_vpn_rotate)

    vpn_countries = vpn_sub.add_parser(
        "countries", help="list countries with active OpenVPN servers"
    )
    vpn_countries.add_argument(
        "--provider",
        default=None,
        help="filter to one provider id (vpngate, vpngate-mirror, riseup, coopvpn, vpnbook, or auto)",
    )
    vpn_countries.add_argument(
        "--probe",
        action="store_true",
        help="measure one relay per country/provider live for real latency",
    )
    vpn_countries.add_argument(
        "--json", action="store_true", help="output machine-readable JSON"
    )
    vpn_countries.set_defaults(func=_cmd_vpn_countries)

    vpn_speedtest = vpn_sub.add_parser(
        "speedtest", help="measure egress latency and download speed"
    )
    vpn_speedtest.add_argument(
        "--json", action="store_true", help="output machine-readable JSON"
    )
    vpn_speedtest.set_defaults(func=_cmd_vpn_speedtest)

    vpn_helper = vpn_sub.add_parser(
        "helper", help="install or check the one-time passwordless macOS root helper"
    )
    vpn_helper_sub = vpn_helper.add_subparsers(
        dest="vpn_helper_command", metavar="<subcommand>"
    )
    vpn_helper_status = vpn_helper_sub.add_parser(
        "status", help="show whether the passwordless root helper is installed"
    )
    vpn_helper_status.add_argument(
        "--json", action="store_true", help="output machine-readable JSON"
    )
    vpn_helper_status.set_defaults(func=_cmd_vpn_helper_status)

    vpn_helper_install = vpn_helper_sub.add_parser(
        "install", help="install the root helper once (one admin prompt)"
    )
    vpn_helper_install.add_argument(
        "--json", action="store_true", help="output machine-readable JSON"
    )
    vpn_helper_install.set_defaults(func=_cmd_vpn_helper_install)

    vpn_helper_uninstall = vpn_helper_sub.add_parser(
        "uninstall", help="remove the root helper and sudoers rule"
    )
    vpn_helper_uninstall.add_argument(
        "--json", action="store_true", help="output machine-readable JSON"
    )
    vpn_helper_uninstall.set_defaults(func=_cmd_vpn_helper_uninstall)

    # mac -------------------------------------------------------------------
    mac = subparsers.add_parser("mac", help="control the macOS system HTTP/HTTPS proxy")
    mac_sub = mac.add_subparsers(dest="mac_command", metavar="<subcommand>")
    mac_on = mac_sub.add_parser(
        "on", help="route macOS HTTP/HTTPS traffic through the local proxy"
    )
    mac_on.add_argument(
        "--host", default=DEFAULT_HOST, help="proxy host (default: %(default)s)"
    )
    mac_on.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="proxy port (default: %(default)s)",
    )
    mac_on.add_argument(
        "--service", default=None, help="network service name (default: auto-detect)"
    )
    mac_on.set_defaults(func=_cmd_mac_on)
    mac_off = mac_sub.add_parser("off", help="disable the macOS HTTP/HTTPS proxy")
    mac_off.add_argument(
        "--service", default=None, help="network service name (default: auto-detect)"
    )
    mac_off.set_defaults(func=_cmd_mac_off)
    mac_status = mac_sub.add_parser(
        "status", help="show the macOS HTTP/HTTPS proxy settings"
    )
    mac_status.add_argument(
        "--service", default=None, help="network service name (default: auto-detect)"
    )
    mac_status.set_defaults(func=_cmd_mac_status)

    # tor -------------------------------------------------------------------
    tor = subparsers.add_parser(
        "tor", help="manage a Tor daemon restricted to US exits"
    )
    tor_sub = tor.add_subparsers(dest="tor_command", metavar="<subcommand>")
    tor_start = tor_sub.add_parser("start", help="start Tor with US exit nodes")
    tor_start.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="startup timeout in seconds (default: %(default)s)",
    )
    _add_country_argument(tor_start)
    tor_start.set_defaults(func=_cmd_tor_start)
    tor_stop = tor_sub.add_parser("stop", help="stop the Tor daemon")
    tor_stop.set_defaults(func=_cmd_tor_stop)
    tor_status = tor_sub.add_parser("status", help="show Tor status")
    tor_status.set_defaults(func=_cmd_tor_status)

    # gateway ---------------------------------------------------------------
    gw = subparsers.add_parser(
        "gateway",
        help="run the Linux WireGuard + OpenVPN gateway and iPhone PWA web app",
    )
    gw.add_argument("--host", default="0.0.0.0", help="HTTP bind address (default: %(default)s)")
    gw.add_argument(
        "--port",
        type=int,
        default=web_app.DEFAULT_WEB_PORT,
        help="HTTP port (default: %(default)s)",
    )
    gw.add_argument(
        "--data-dir",
        default="/data",
        help="persistent directory for WireGuard keys and caches (default: %(default)s)",
    )
    gw.add_argument(
        "--wg-port",
        type=int,
        default=51820,
        help="WireGuard UDP listen port (default: %(default)s)",
    )
    gw.add_argument("--wg-tailscale", default="", help="Tailscale host for iPhone WireGuard QR")
    gw.add_argument("--wg-lan", default="", help="LAN host for iPhone WireGuard QR")
    gw.add_argument(
        "--relay-host",
        default="",
        help="public TLS host of the Apple Network Relay (default: $FREEVPN_RELAY_HOST)",
    )
    gw.add_argument(
        "--no-bootstrap",
        action="store_true",
        help="skip WireGuard/iptables bootstrap (for UI preview only)",
    )
    gw.set_defaults(func=_cmd_gateway)

    # Feature modules in us_proxy/commands/ add their own subcommands.
    from . import commands

    commands.register_all(subparsers)

    return parser


def _cmd_gateway(args: argparse.Namespace) -> int:
    web_app.run_gateway_server(
        host=args.host,
        port=args.port,
        data_dir=args.data_dir,
        wg_port=args.wg_port,
        wg_tailscale_host=args.wg_tailscale,
        wg_lan_host=args.wg_lan,
        relay_host=args.relay_host,
        bootstrap=not bool(args.no_bootstrap),
    )
    return 0


def main(args: Optional[Sequence[str]] = None) -> int:
    from . import config as user_config
    from . import log as user_log

    argv = list(sys.argv[1:] if args is None else args)
    parser = build_parser()
    user_config.propagate_global_arguments(parser)
    user_config.install_suggestions(parser)
    json_argv = _json_contract_argv(argv, parser)
    try:
        parsed = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        if json_argv and code:
            # argparse explained the problem on stderr; the app still needs
            # an answer it can decode.
            _emit_json_failure(
                "invalid arguments: " + " ".join(argv), "invalid_arguments"
            )
        raise

    # Fill options the user did not type: env > profile > config > default.
    # ``config``/``profile``/``completion`` set ``lenient_config`` so a broken
    # file or unknown profile never stops them from repairing it.
    lenient = bool(getattr(parsed, "lenient_config", False))
    path = user_config.config_path(getattr(parsed, "global_config", None))
    try:
        layers = user_config.load_layers(
            path, getattr(parsed, "global_profile", None), strict=False
        )
    except user_config.ConfigError as exc:
        if not lenient:
            print(f"Error: {exc}", file=sys.stderr)
            if json_argv:
                _emit_json_failure(f"configuration error: {exc}", "config_error")
            return 2
        layers = user_config.Layers(path=path)
    explicit = user_config.explicit_dests(parser, argv)
    try:
        applied = user_config.apply_to_namespace(parser, parsed, layers, explicit)
    except user_config.ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        if json_argv:
            _emit_json_failure(f"configuration error: {exc}", "config_error")
        return 2
    if not lenient:
        for warning in layers.warnings:
            user_config.warn(warning)

    verbose = int(getattr(parsed, "global_verbose", 0) or 0)
    quiet = int(getattr(parsed, "global_quiet", 0) or 0)
    if "global_log_level" not in explicit and (verbose or quiet):
        level = user_log.resolve_level(None, verbose, quiet)
    else:
        level = user_log.resolve_level(
            getattr(parsed, "global_log_level", None) or user_log.DEFAULT_LEVEL
        )
    no_color = bool(getattr(parsed, "global_no_color", False))
    if no_color:
        # Exported so helpers and child processes stay plain as well.
        os.environ["NO_COLOR"] = "1"
    logger = user_log.setup_logging(
        level,
        getattr(parsed, "global_log_format", None) or "text",
        color=False if no_color else None,
    )
    for dest, source in sorted(applied.items()):
        logger.debug("%s=%r from %s", dest, getattr(parsed, dest, None), source)

    command = getattr(parsed, "command", None)
    if not command:
        parser.print_help()
        return 1
    handler = getattr(parsed, "func", None)
    if handler is None:
        # A group such as ``pool`` without a subcommand.
        parser.print_help()
        return 1
    if _json_contract_applies(parsed):
        return _run_json_command(handler, parsed)
    try:
        result = handler(parsed)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    return int(result or 0)


# ---------------------------------------------------------------------------
# --json contract: one object on stdout, on every path
# ---------------------------------------------------------------------------

#: Top-level commands whose ``--json`` answer is a single object read by the
#: macOS app (``vpn-watch`` streams one object per event and is not one).
_JSON_CONTRACT_COMMANDS = frozenset({"vpn", "doctor", "leaktest"})


class _Terminated(BaseException):
    """SIGTERM turned into an exception so ``finally`` blocks still run.

    A ``BaseException`` like ``KeyboardInterrupt``: the backend's ``except
    Exception`` handlers must not swallow it and carry on.
    """


#: Global options that take a separate value, for when no parser is at hand.
_GLOBAL_VALUE_OPTIONS = frozenset({"--profile", "--config", "--log-level", "--log-format"})


def _top_level_command(
    argv: Sequence[str], parser: Optional[argparse.ArgumentParser] = None
) -> Optional[str]:
    """The command word of ``argv``, skipping the global options before it.

    ``--profile work vpn status`` names ``vpn``, not ``work``: an option that
    takes a value consumes the next word unless it is spelled ``--opt=value``.
    Unique abbreviations (``--prof work``) count, as argparse accepts them.
    """
    if parser is not None:
        takes_value = {
            string
            for string, action in parser._option_string_actions.items()  # noqa: SLF001
            if action.nargs != 0
        }
        known = set(parser._option_string_actions)  # noqa: SLF001
    else:
        takes_value = set(_GLOBAL_VALUE_OPTIONS)
        known = set(takes_value)
    words = iter(argv)
    for word in words:
        if word == "--":
            return next(words, None)
        if not word.startswith("-") or word == "-":
            return word
        if "=" in word:
            continue
        if word.startswith("--") and word not in known:
            matches = [string for string in known if string.startswith(word)]
            word = matches[0] if len(matches) == 1 else word
        if word in takes_value:
            next(words, None)
    return None


def _json_contract_argv(
    argv: Sequence[str], parser: Optional[argparse.ArgumentParser] = None
) -> bool:
    """Whether ``argv`` asks a contract command for JSON (before parsing)."""
    return "--json" in argv and _top_level_command(argv, parser) in _JSON_CONTRACT_COMMANDS


def _json_contract_applies(parsed: argparse.Namespace) -> bool:
    return bool(getattr(parsed, "json", False)) and (
        getattr(parsed, "command", None) in _JSON_CONTRACT_COMMANDS
    )


def _emit_json_failure(error: str, error_code: str) -> None:
    """The answer of a contract command that could not produce its own."""
    channel = json_contract.active()
    if channel is not None and channel.emitted:
        return
    json_contract.emit({"ok": False, "error": error, "error_code": error_code})


def _command_label(parsed: argparse.Namespace) -> str:
    parts = [str(getattr(parsed, "command", "") or "")]
    for attr in ("vpn_command", "vpn_helper_command"):
        value = getattr(parsed, attr, None)
        if value:
            parts.append(str(value))
    return " ".join(part for part in parts if part) or "us-proxy"


def _run_json_command(handler: Any, parsed: argparse.Namespace) -> int:
    """Run a contract command so stdout always holds exactly one JSON object.

    Stray prints go to stderr, an exception or an interrupt (Ctrl-C, or the
    SIGTERM the app sends at its time budget) still answers with
    ``{"ok": false, "error", "error_code"}``, and for ``vpn`` commands the
    exit status follows ``ok``.  ``doctor`` keeps its documented exit 0 for a
    report with failing checks (``--strict`` changes that).
    """
    label = _command_label(parsed)
    previous_term: Any = None
    installed = False

    def _on_sigterm(signum: int, frame: Any) -> None:
        # A second SIGTERM ends the process the default way.
        with _suppress_signal_errors():
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
        raise _Terminated()

    with _suppress_signal_errors():
        previous_term = signal.signal(signal.SIGTERM, _on_sigterm)
        installed = True
    code: int
    try:
        with json_contract.single_object() as channel:
            try:
                code = int(handler(parsed) or 0)
            except KeyboardInterrupt:
                print("\nInterrupted.", file=sys.stderr)
                _emit_json_failure(f"{label} was interrupted before it finished", "interrupted")
                code = 130
            except _Terminated:
                print(f"{label}: terminated (SIGTERM).", file=sys.stderr)
                _emit_json_failure(
                    f"{label} was stopped before it finished (SIGTERM)", "terminated"
                )
                code = 143
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
                if not channel.emitted:
                    _emit_json_failure(f"{label} exited without an answer", "internal_error")
            except Exception as exc:
                import traceback

                traceback.print_exc(file=sys.stderr)
                detail = str(exc) or type(exc).__name__
                _emit_json_failure(f"{label} failed: {detail}", "internal_error")
                code = 1
            if not channel.emitted:
                _emit_json_failure(f"{label} produced no answer", "internal_error")
                code = code or 1
            payload = channel.payload or {}
    finally:
        if installed:
            with _suppress_signal_errors():
                signal.signal(signal.SIGTERM, previous_term or signal.SIG_DFL)
    if getattr(parsed, "command", None) == "vpn" and "ok" in payload:
        if payload.get("ok") is False:
            return code or 1
        return 0
    return code


def _suppress_signal_errors() -> Any:
    """``signal.signal`` only works on the main thread; elsewhere it is a no-op."""
    import contextlib

    return contextlib.suppress(ValueError, OSError, TypeError)


if __name__ == "__main__":  # pragma: no cover - exercised via the root script
    sys.exit(main())
