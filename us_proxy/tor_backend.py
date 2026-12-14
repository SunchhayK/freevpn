"""Manage a local Tor daemon restricted to United States exit nodes.

The daemon is launched with ``--ExitNodes {us} --StrictNodes 1`` and its
SOCKS port is validated against :mod:`us_proxy.geo` before the backend is
declared ready.  No installation is attempted when the binary is missing.
"""

from __future__ import annotations

import os
import shutil
import signal
import socket
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from . import geo

__all__ = [
    "DEFAULT_SOCKS_PORT",
    "DEFAULT_STATE_DIR",
    "TorBackend",
    "TorError",
    "TorExitError",
    "TorNotFoundError",
    "TorStatus",
    "tor_available",
]

DEFAULT_SOCKS_PORT = 9050
DEFAULT_STATE_DIR = Path.home() / ".us-proxy" / "tor"


class TorError(RuntimeError):
    """Raised when Tor cannot be started or stopped."""


class TorNotFoundError(TorError):
    """Raised when the ``tor`` executable is not on PATH."""


class TorExitError(TorError):
    """Raised when the running Tor instance is not exiting in the US."""


def tor_available() -> bool:
    return shutil.which("tor") is not None


@dataclass
class TorStatus:
    running: bool
    pid: Optional[int]
    socks_port: int
    data_dir: str
    pid_file: str
    log_file: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # The process exists but belongs to someone else.
        return True
    except OSError:
        return False
    return True


def _port_open(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _process_name(pid: int) -> Optional[str]:
    """Executable name of ``pid`` (``ps -o comm=``), or None when unknown."""
    try:
        result = subprocess.run(
            ["ps", "-o", "comm=", "-p", str(int(pid))],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    name = result.stdout.strip()
    return name or None


def _pid_is_tor(pid: int) -> bool:
    """True when ``pid`` is alive and runs a ``tor`` executable.

    A stale pid file may point at a recycled PID; without this check any live
    process would count as "our Tor" and traffic would be sent to whatever
    listens on the SOCKS port.
    """
    if not _pid_alive(pid):
        return False
    name = _process_name(pid)
    if name is None:
        return False
    # Exact executable name only: ``tor`` or ``tor.real`` (Tor Browser), never
    # a substring match that would accept ``monitor``, ``editor``, ``storaged``.
    base = os.path.basename(name).lower()
    return base == "tor" or base.startswith("tor.")

# ``is_running`` is consulted on every request in ``auto``/``tor`` mode; cache
# the (ps + connect) answer briefly.
_RUNNING_CACHE_TTL = 2.0


class TorBackend:
    """Start, stop and inspect a US-only Tor daemon."""

    def __init__(
        self,
        socks_port: int = DEFAULT_SOCKS_PORT,
        data_dir: Optional[str | Path] = None,
        tor_binary: Optional[str] = None,
        popen: Callable[..., Any] = subprocess.Popen,
        which: Callable[[str], Optional[str]] = shutil.which,
        geo_check: Optional[Callable[[str], geo.GeoInfo]] = None,
        country: str = "US",
    ) -> None:
        self.socks_port = int(socks_port)
        self.data_dir = (
            Path(data_dir).expanduser() if data_dir else DEFAULT_STATE_DIR
        )
        self.country = geo.normalize_country(country)
        self._tor_binary = tor_binary
        self._popen = popen
        self._which = which
        self._geo_check = geo_check
        self._running_cache: tuple[Optional[int], float, bool] = (None, 0.0, False)

    # -- paths ------------------------------------------------------------

    @property
    def pid_file(self) -> Path:
        return self.data_dir / "tor.pid"

    @property
    def log_file(self) -> Path:
        return self.data_dir / "tor.log"

    @property
    def country_file(self) -> Path:
        return self.data_dir / "tor.country"

    def _read_country(self) -> Optional[str]:
        try:
            text = self.country_file.read_text(encoding="utf-8").strip()
        except OSError:
            return None
        if not text:
            return None
        try:
            return geo.normalize_country(text)
        except ValueError:
            return None

    @property
    def proxy_url(self) -> str:
        return f"socks5h://127.0.0.1:{self.socks_port}"

    @property
    def binary(self) -> Optional[str]:
        return self._tor_binary or self._which("tor")

    def is_available(self) -> bool:
        return bool(self.binary or self._which("tor"))

    # -- process state ----------------------------------------------------

    def read_pid(self) -> Optional[int]:
        try:
            text = self.pid_file.read_text(encoding="utf-8").strip()
        except OSError:
            return None
        try:
            return int(text)
        except ValueError:
            return None

    def is_running(self) -> bool:
        """True when the pid file names a live ``tor`` and its SOCKS port answers."""
        pid = self.read_pid()
        if not pid:
            return False
        now = time.monotonic()
        cached_pid, cached_until, cached = self._running_cache
        if cached_pid == pid and now < cached_until:
            return cached
        running = _pid_is_tor(pid) and _port_open(self.socks_port)
        self._running_cache = (pid, now + _RUNNING_CACHE_TTL, running)
        return running

    def status(self) -> TorStatus:
        pid = self.read_pid()
        running = self.is_running()
        return TorStatus(
            running=running,
            pid=pid if running else None,
            socks_port=self.socks_port,
            data_dir=str(self.data_dir),
            pid_file=str(self.pid_file),
            log_file=str(self.log_file),
        )

    # -- lifecycle --------------------------------------------------------

    def build_command(self) -> list[str]:
        return [
            self.binary or "tor",
            "--SocksPort",
            str(self.socks_port),
            "--DataDirectory",
            str(self.data_dir),
            "--ExitNodes",
            f"{{{self.country.lower()}}}",
            "--StrictNodes",
            "1",
            "--PidFile",
            str(self.pid_file),
            "--Log",
            f"notice file {self.log_file}",
            "--RunAsDaemon",
            "1",
        ]

    def start(
        self,
        wait: bool = True,
        timeout: float = 60.0,
        verify_exit: bool = True,
    ) -> TorStatus:
        """Launch Tor and wait until its SOCKS port answers.

        Raises :class:`TorNotFoundError` when the binary is missing and
        :class:`TorExitError` when the exit node is not in the US.
        """
        if self.is_running():
            running_country = self._read_country()
            if running_country and running_country != self.country:
                raise TorError(
                    f"Tor is already running for {running_country}, not {self.country}. "
                    "Stop it first with './us-proxy tor stop'."
                )
            return self.status()

        binary = self.binary
        if not binary:
            raise TorNotFoundError(
                "Tor binary not found on PATH. Install it via 'brew install tor'."
            )

        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise TorError(f"Could not create Tor data directory {self.data_dir}: {exc}") from exc

        # A stale pid file from a dead (or recycled) PID would confuse the
        # readiness wait; a live Tor whose port is not up yet is left alone.
        if self.pid_file.exists() and not _pid_is_tor(self.read_pid() or 0):
            try:
                self.pid_file.unlink()
            except OSError:
                pass

        try:
            self._popen(
                self.build_command(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
        except FileNotFoundError as exc:
            raise TorNotFoundError(
                "Tor binary not found on PATH. Install it via 'brew install tor'."
            ) from exc
        except OSError as exc:
            raise TorError(f"Could not launch Tor: {exc}") from exc

        try:
            self.country_file.write_text(f"{self.country}\n", encoding="utf-8")
        except OSError:
            pass

        if wait:
            try:
                self.wait_until_ready(timeout=timeout)
                if verify_exit:
                    self.verify_us_exit(timeout=timeout)
            except BaseException:
                try:
                    self.stop()
                except Exception:  # noqa: BLE001
                    pass
                raise
        return self.status()

    def wait_until_ready(self, timeout: float = 60.0) -> int:
        """Block until the SOCKS port accepts connections; return the Tor PID."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            pid = self.read_pid()
            if pid and _pid_is_tor(pid) and _port_open(self.socks_port):
                return pid
            time.sleep(0.5)
        raise TorError(
            f"Tor did not open 127.0.0.1:{self.socks_port} within {timeout:.0f}s. "
            f"Check {self.log_file} for details."
        )

    def verify_us_exit(
        self, timeout: float = 45.0, retry_delay: float = 2.0
    ) -> geo.GeoInfo:
        """Confirm the running Tor instance geolocates to :attr:`country`."""
        target = self.country
        check = self._geo_check or (
            lambda url: geo.get_geo(proxy=url, timeout=10.0, use_cache=False)
        )
        deadline = time.monotonic() + timeout
        last_error: Optional[Exception] = None
        last_code = ""
        while True:
            try:
                info = check(self.proxy_url)
            except Exception as exc:  # provider unreachable, circuit still building
                last_error = exc
            else:
                if info.country_code.upper() == target:
                    return info
                last_code = info.country_code or "unknown"
                last_error = TorExitError(
                    f"Tor exit node is {last_code} ({info.country or 'unknown'}), "
                    f"not {target}"
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(retry_delay, remaining))
        raise TorExitError(
            f"Tor did not produce a {target} exit within {timeout:.0f}s"
            + (f" (last country: {last_code})" if last_code else "")
            + (f": {last_error}" if last_error else "")
        )

    #: Alias: the same check, named for non-US targets.
    verify_country_exit = verify_us_exit

    def stop(self, timeout: float = 15.0) -> bool:
        """Stop the daemon started from this data directory."""
        pid = self.read_pid()
        if not pid:
            self._remove_pid_file()
            return False
        alive = _pid_alive(pid)
        if alive and not _pid_is_tor(pid):
            # The PID was recycled by an unrelated process: never signal it.
            self._remove_pid_file()
            return False
        if alive:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                self._remove_pid_file()
                return False
            except OSError as exc:
                raise TorError(f"Could not stop Tor process {pid}: {exc}") from exc

            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if not _pid_alive(pid):
                    break
                time.sleep(0.25)
            else:
                raise TorError(
                    f"Tor process {pid} did not exit within {timeout:.0f}s; "
                    "stop it manually with 'kill <pid>'."
                )
        self._remove_pid_file()
        return True

    def _remove_pid_file(self) -> None:
        for path in (self.pid_file, self.country_file):
            try:
                path.unlink()
            except OSError:
                pass
