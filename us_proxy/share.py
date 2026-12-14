"""Serve one exported OpenVPN profile over the LAN.

The iPhone and Windows paths both end at the same artifact: a ``.ovpn`` file
imported into an OpenVPN client. This module puts that file on a small,
single-purpose HTTP server so a phone can fetch it from a URL (or a scanned QR
code) without a cable, AirDrop or cloud drive.

The server only ever answers with the one profile it was started with; it is
not a general file server. It is meant for a trusted local network and for as
long as the import takes: by default it binds the LAN address it advertises
rather than every interface, and the profile lives under a random path segment
(``http://<lan-ip>:<port>/<token>/us-vpn.ovpn``) that only the printed URL and
QR code carry, so a neighbour cannot fetch it by guessing ``/``.
"""

from __future__ import annotations

import hmac
import http.server
import secrets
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
#: ``secrets.token_urlsafe`` bytes in the per-server URL path segment.
TOKEN_BYTES = 16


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


def profile_url(
    advertise_host: str, port: int, filename: str = "us-vpn.ovpn", token: str = ""
) -> str:
    host = (
        f"[{advertise_host}]"
        if ":" in advertise_host and not advertise_host.startswith("[")
        else advertise_host
    )
    prefix = f"/{quote(token)}" if token else ""
    return f"http://{host}:{port}{prefix}/{quote(filename)}"


def _handler_for(
    payload: bytes,
    filename: str,
    stats: dict,
    served_event: Optional[threading.Event] = None,
    token: str = "",
) -> type:
    prefix = f"/{token}" if token else ""
    #: Paths that return the profile; everything else is a 404.
    allowed_paths = (
        f"{prefix}/{filename}",
        f"{prefix}/profile.ovpn",
        f"{prefix}/",
    ) + ((prefix,) if prefix else ())

    class ProfileHandler(http.server.BaseHTTPRequestHandler):
        def _allowed(self) -> bool:
            # Compared as bytes: compare_digest raises on non-ASCII str, and a
            # request path is attacker-chosen.  Constant-time per candidate:
            # the token is the only thing standing between the LAN and the
            # profile.
            path = unquote(urlsplit(self.path).path).encode("utf-8", "surrogateescape")
            return any(
                hmac.compare_digest(path, allowed.encode("utf-8")) for allowed in allowed_paths
            )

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
        host: Optional[str] = None,
        port: int = 0,
        advertise_host: Optional[str] = None,
        token: Optional[str] = None,
    ) -> None:
        """Bind ``host`` (default: the LAN address from :func:`local_ip`).

        ``token`` is the random URL path segment; leave it ``None`` for a fresh
        ``secrets.token_urlsafe`` value, which is what every caller but a test
        should do.
        """
        target = Path(path).expanduser()
        self.path = target
        self.filename = target.name
        self.payload = target.read_bytes()
        self.token = token if token is not None else secrets.token_urlsafe(TOKEN_BYTES)
        self._stats = {"served": 0}
        self._served_event = threading.Event()
        if host is None:
            host = local_ip()
        self._httpd = http.server.ThreadingHTTPServer(
            (host, port),
            _handler_for(
                self.payload,
                self.filename,
                self._stats,
                self._served_event,
                token=self.token,
            ),
        )
        self._httpd.daemon_threads = True
        self.host = host
        self.port = int(self._httpd.server_address[1])
        if advertise_host is None:
            advertise_host = host if host not in ("0.0.0.0", "::") else local_ip()
        self.advertise_host = advertise_host
        self.url = profile_url(advertise_host, self.port, self.filename, self.token)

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
    host: Optional[str] = None,
    port: int = 0,
    *,
    once: bool = False,
    timeout: Optional[float] = None,
    show_qr: bool = True,
    out: Callable[[str], None] = print,
) -> int:
    """Serve ``path`` until interrupted, for one download, or for ``timeout``.

    ``host`` ``None`` binds the detected LAN address (see
    :class:`ProfileServer`).  Returns a process-style exit code: 0 after a
    clean serve or a Ctrl-C, 1 if the server could not start or a ``--once``
    wait timed out.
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