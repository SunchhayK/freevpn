"""macOS system proxy control through ``networksetup``.

Every state-changing call goes through an injectable ``executor``
(``subprocess.run`` by default) so callers and tests can inspect or stub the
commands instead of touching the host's network settings.
"""

from __future__ import annotations

import subprocess
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

__all__ = [
    "SystemProxyError",
    "UnsupportedPlatformError",
    "NETWORK_SETUP",
    "get_active_service",
    "get_system_proxy_status",
    "enable_system_proxy",
    "disable_system_proxy",
    "is_system_proxy_enabled",
]

NETWORK_SETUP = "networksetup"
ROUTE = "route"

Executor = Callable[..., Any]


class SystemProxyError(RuntimeError):
    """Raised when ``networksetup`` fails or no network service is found."""


class UnsupportedPlatformError(SystemProxyError):
    """Raised when system proxy control is attempted off macOS."""


def _check_platform(executor: Executor) -> None:
    if executor is subprocess.run and sys.platform != "darwin":
        raise UnsupportedPlatformError(
            "System proxy control is only implemented for macOS (networksetup)."
        )


def _execute(args: Sequence[str], executor: Executor) -> Any:
    try:
        return executor(list(args), capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:
        raise SystemProxyError(
            f"`{args[0]}` is not available. System proxy control requires macOS."
        ) from exc
    except OSError as exc:
        raise SystemProxyError(f"Could not run '{' '.join(args)}': {exc}") from exc


def _run(args: Sequence[str], executor: Executor) -> str:
    _check_platform(executor)
    completed = _execute(args, executor)
    if getattr(completed, "returncode", 0) != 0:
        detail = (
            getattr(completed, "stderr", "") or getattr(completed, "stdout", "") or ""
        ).strip()
        message = f"Command failed: {' '.join(args)}"
        if detail:
            message += f" — {detail}"
        message += " (networksetup changes may require administrator privileges)"
        raise SystemProxyError(message)
    return getattr(completed, "stdout", "") or ""


def _run_soft(args: Sequence[str], executor: Executor) -> str:
    """Run a read-only command, returning '' instead of raising on failure."""
    _check_platform(executor)
    try:
        completed = _execute(args, executor)
    except SystemProxyError:
        return ""
    if getattr(completed, "returncode", 0) != 0:
        return ""
    return getattr(completed, "stdout", "") or ""


# ---------------------------------------------------------------------------
# service discovery
# ---------------------------------------------------------------------------


def _default_interface(executor: Executor) -> Optional[str]:
    output = _run_soft([ROUTE, "-n", "get", "default"], executor)
    for line in output.splitlines():
        key, _, value = line.partition(":")
        if key.strip().lower() == "interface":
            return value.strip() or None
    return None


def _list_services(executor: Executor) -> List[Tuple[str, bool]]:
    """Return ``(service name, enabled)`` pairs in system order."""
    services: List[Tuple[str, bool]] = []
    output = _run_soft([NETWORK_SETUP, "-listallnetworkservices"], executor)
    for line in output.splitlines():
        name = line.strip()
        if not name or name.startswith("An asterisk"):
            continue
        if name.startswith("*"):
            services.append((name[1:].strip(), False))
        else:
            services.append((name, True))
    return services


def _service_orders(executor: Executor) -> List[Tuple[str, str]]:
    """Map ``(network service, device)`` from ``-listnetworkserviceorder``."""
    pairs: List[Tuple[str, str]] = []
    output = _run_soft([NETWORK_SETUP, "-listnetworkserviceorder"], executor)
    current: Optional[str] = None
    for line in output.splitlines():
        text = line.strip()
        if not text:
            continue
        if text.startswith("(Hardware Port:"):
            if current:
                _, _, tail = text.partition("Device:")
                device = tail.strip().rstrip(")").strip()
                if device:
                    pairs.append((current, device))
                current = None
            continue
        if text.startswith("(") and ")" in text:
            candidate = text.split(")", 1)[1].strip()
            if candidate:
                current = candidate
    return pairs


VIRTUAL_DEVICE_PREFIXES = (
    "utun",
    "ipsec",
    "lo",
    "gif",
    "stf",
    "awdl",
    "llw",
    "p2p",
    "ap",
    "anpi",
    "vmenet",
    "tun",
    "tap",
)


def _is_physical_device(device: str) -> bool:
    return bool(device) and not device.startswith(VIRTUAL_DEVICE_PREFIXES)


def _interface_is_active(device: str, executor: Executor) -> bool:
    """True when ``ifconfig <device>`` reports carrier or an assigned address."""
    output = _run_soft(["ifconfig", device], executor)
    if not output:
        return False
    status_active: Optional[bool] = None
    has_inet = False
    for line in output.splitlines():
        text = line.strip()
        if text.lower().startswith("status:"):
            status_active = text.split(":", 1)[1].strip().lower() == "active"
        elif text.startswith("inet "):
            has_inet = True
    if status_active is not None:
        return status_active
    return has_inet


def get_active_service(executor: Executor = subprocess.run) -> str:
    """Best-effort detection of the network service carrying default traffic."""
    interface = _default_interface(executor)
    services = _list_services(executor)
    enabled = {name for name, is_enabled in services if is_enabled}
    order = _service_orders(executor)
    if interface:
        for service, device in order:
            if device == interface and (not enabled or service in enabled):
                return service
        # VPN tunnels (utun*) are not tied to a hardware service, so fall back
        # to an enabled physical interface that is actually up.
        for service, device in order:
            if enabled and service not in enabled:
                continue
            if _is_physical_device(device) and _interface_is_active(device, executor):
                return service
    for service, is_enabled in services:
        if is_enabled:
            return service
    raise SystemProxyError(
        "Could not determine an active network service; pass service=... explicitly."
    )


# ---------------------------------------------------------------------------
# proxy state
# ---------------------------------------------------------------------------


def _parse_proxy_output(output: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "enabled": False,
        "server": "",
        "port": 0,
        "authenticated": False,
    }
    for line in output.splitlines():
        key, separator, value = line.partition(":")
        if not separator:
            continue
        key = key.strip().lower()
        value = value.strip()
        if key == "enabled":
            result["enabled"] = value.lower() in {"yes", "on", "1", "true"}
        elif key == "server":
            result["server"] = value
        elif key == "port":
            try:
                result["port"] = int(value)
            except ValueError:
                result["port"] = 0
        elif key.startswith("authenticated proxy enabled"):
            result["authenticated"] = value.lower() in {"yes", "1", "on", "true"}
    return result


def get_system_proxy_status(
    service: Optional[str] = None, executor: Executor = subprocess.run
) -> Dict[str, Any]:
    """Return the HTTP and HTTPS proxy settings for one network service."""
    active = service or get_active_service(executor)
    web = _parse_proxy_output(
        _run([NETWORK_SETUP, "-getwebproxy", active], executor)
    )
    secure = _parse_proxy_output(
        _run([NETWORK_SETUP, "-getsecurewebproxy", active], executor)
    )
    return {"service": active, "web": web, "secure_web": secure}


def is_system_proxy_enabled(
    service: Optional[str] = None, executor: Executor = subprocess.run
) -> bool:
    status = get_system_proxy_status(service=service, executor=executor)
    return bool(status["web"]["enabled"] and status["secure_web"]["enabled"])


def enable_system_proxy(
    host: str = "127.0.0.1",
    port: int = 8080,
    service: Optional[str] = None,
    executor: Executor = subprocess.run,
) -> Dict[str, Any]:
    """Point the service's HTTP and HTTPS proxies at ``host:port``."""
    if not host:
        raise SystemProxyError("A proxy host is required")
    try:
        port_number = int(port)
    except (TypeError, ValueError) as exc:
        raise SystemProxyError(f"Invalid proxy port: {port!r}") from exc
    if not 1 <= port_number <= 65535:
        raise SystemProxyError(f"Port out of range: {port_number}")

    active = service or get_active_service(executor)
    commands = [
        [NETWORK_SETUP, "-setwebproxy", active, host, str(port_number)],
        [NETWORK_SETUP, "-setsecurewebproxy", active, host, str(port_number)],
        [NETWORK_SETUP, "-setwebproxystate", active, "on"],
        [NETWORK_SETUP, "-setsecurewebproxystate", active, "on"],
    ]
    for command in commands:
        _run(command, executor)
    return get_system_proxy_status(service=active, executor=executor)


def disable_system_proxy(
    service: Optional[str] = None, executor: Executor = subprocess.run
) -> Dict[str, Any]:
    """Switch the service's HTTP and HTTPS proxies off."""
    active = service or get_active_service(executor)
    for command in (
        [NETWORK_SETUP, "-setwebproxystate", active, "off"],
        [NETWORK_SETUP, "-setsecurewebproxystate", active, "off"],
    ):
        _run(command, executor)
    return get_system_proxy_status(service=active, executor=executor)
