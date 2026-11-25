"""Serve one exported OpenVPN profile over the LAN.

The iPhone and Windows paths both end at the same artifact: a ``.ovpn`` file
imported into an OpenVPN client. This module puts that file on a small,
single-purpose HTTP server so a phone can fetch it from a URL (or a scanned QR
code) without a cable, AirDrop or cloud drive.

The server only ever answers with the one profile it was started with; it is
not a general file server. It is unauthenticated, so it is meant for a trusted
local network and for as long as the import takes.
"""

from __future__ import annotations

import http.server
import socket
import sys
import threading
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import quote, unquote, urlsplit

__all__ = [
    "ProfileServer",
    "local_ip",
    "profile_url",
]

PROFILE_CONTENT_TYPE = "application/x-openvpn-profile"
#: Paths that return the profile; everything else is a 404.
PROFILE_PATHS = ("/", "/profile.ovpn")


def local_ip() -> str:
    """Return this host's LAN address without sending any traffic.

    ``connect`` on a UDP socket only selects a route and fills in the local
    address; no packet leaves the machine.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        pass
    finally:
        sock.close()
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "127.0.0.1"


def profile_url(advertise_host: str, port: int, filename: str = "us-vpn.ovpn") -> str:
    host = (
        f"[{advertise_host}]"
        if ":" in advertise_host and not advertise_host.startswith("[")
        else advertise_host
    )
    return f"http://{host}:{port}/{quote(filename)}"


def _handler_for(
    payload: bytes,
    filename: str,
    stats: dict,
    served_event: Optional[threading.Event] = None,
) -> type:
    class ProfileHandler(http.server.BaseHTTPRequestHandler):
        def _allowed(self) -> bool:
            path = unquote(urlsplit(self.path).path)
            return path in PROFILE_PATHS or path == f"/{filename}"

        def _send(self, include_body: bool) -> None:
            if not self._allowed():
                self.send_error(404, "Only the shared profile is available")
                return
            self.send_response(200)
            self.send_header("Content-Type", PROFILE_CONTENT_TYPE)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header(
                "Content-Disposition", f'attachment; filename="{filename}"'
            )
            self.end_headers()
            if include_body:
                self.wfile.write(payload)
                stats["served"] += 1
                if served_event is not None:
                    served_event.set()

        def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            self._send(True)

        def do_HEAD(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            self._send(False)

        def log_message(self, format: str, *args: object) -> None:
            # Keep the terminal clean; the CLI prints what matters.
            return

    return ProfileHandler


class ProfileServer:
    """A tiny HTTP server exposing exactly one OpenVPN profile."""

    def __init__(
        self,
        path: str | Path,
        host: str = "0.0.0.0",
        port: int = 0,
        advertise_host: Optional[str] = None,
    ) -> None:
        target = Path(path).expanduser()
        self.path = target
        self.filename = target.name
        self.payload = target.read_bytes()
        self._stats = {"served": 0}
        self._served_event = threading.Event()
        self._httpd = http.server.ThreadingHTTPServer(
            (host, port),
            _handler_for(
                self.payload, self.filename, self._stats, self._served_event
            ),
        )
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        if advertise_host is None:
            advertise_host = host if host not in ("0.0.0.0", "::") else local_ip()
        self.advertise_host = advertise_host
        self.url = profile_url(advertise_host, self.port, self.filename)

    def serve_forever(self) -> None:
        self._httpd.serve_forever()

    def handle_once(self, timeout: Optional[float] = None) -> bool:
        """Serve requests until the profile itself has been delivered once.

        Browsers often ask for ``/favicon.ico`` first; those 404s must not end
        the wait. Returns ``False`` when ``timeout`` elapses first.
        """
        if self._stats["served"] > 0:
            return True
        if timeout is not None and timeout <= 0:
            return False
        self._served_event.clear()
        thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        thread.start()
        try:
            self._served_event.wait(timeout=timeout)
        finally:
            self._httpd.shutdown()
            thread.join(timeout=2.0)
        return self._stats["served"] > 0

    def shutdown(self) -> None:
        self._httpd.shutdown()

    def close(self) -> None:
        self._httpd.server_close()

    def __enter__(self) -> "ProfileServer":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


def _print_qr(url: str, out: Callable[[str], None]) -> None:
    """Draw the URL as a scannable QR, or print nothing if unavailable."""
    try:
        from .qr import encode, render_ansi
    except Exception:  # pragma: no cover - import guard only
        return
    out(render_ansi(encode(url)))


def serve_profile(
    path: str | Path,
    host: str = "0.0.0.0",
    port: int = 0,
    *,
    once: bool = False,
    timeout: Optional[float] = None,
    show_qr: bool = True,
    out: Callable[[str], None] = print,
) -> int:
    """Serve ``path`` until interrupted, for one download, or for ``timeout``.

    Returns a process-style exit code: 0 after a clean serve or a Ctrl-C, 1 if
    the server could not start or a ``--once`` wait timed out.
    """
    import threading

    try:
        server = ProfileServer(path, host=host, port=port)
    except OSError as exc:
        print(f"Could not start the profile server: {exc}", file=sys.stderr)
        return 1

    out(f"Profile : {server.path}")
    out(f"URL     : {server.url}")
    out("")
    out("iPhone/iPad: OpenVPN Connect -> + -> Import from URL (or scan below).")
    out("Windows    : open the URL in a browser, then import the file.")
    out("")

    if show_qr:
        _print_qr(server.url, out)
        out("")

    timer: Optional[threading.Timer] = None
    if timeout and timeout > 0 and not once:
        timer = threading.Timer(timeout, server.shutdown)
        timer.daemon = True
        timer.start()

    code = 0
    try:
        if once:
            out("Waiting for one download... (Ctrl-C to cancel)")
            served = server.handle_once(timeout if timeout and timeout > 0 else None)
            if served:
                out("Served one download; stopping.")
            else:
                out("Timed out before anything was downloaded.")
                code = 1
        else:
            out("Serving until Ctrl-C" + (f" or {timeout:.0f}s" if timer else "") + ".")
            server.serve_forever()
    except KeyboardInterrupt:
        out("")
        out("Stopped sharing.")
    finally:
        if timer is not None:
            timer.cancel()
        server.close()
    return code