"""Async HTTP/HTTPS forward proxy with pool, Tor, auto and direct upstreams.

``CONNECT`` tunnels retry the next candidate upstream *before* the 200
response is relayed to the client, so a dead proxy never breaks an already
established tunnel.  Failures after 200 are treated as a closed stream.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import json
import os
import struct
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .pool import ProxyPool
from .tor_backend import DEFAULT_SOCKS_PORT, TorBackend

__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "STATE_DIR",
    "STATE_FILE",
    "MODES",
    "ProxyServerError",
    "PortInUseError",
    "UpstreamError",
    "Socks5Error",
    "USProxyServer",
    "socks5_connect",
    "read_state",
    "clear_state",
    "run_server",
]

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
MODES = frozenset({"auto", "pool", "tor", "direct"})

STATE_DIR = Path.home() / ".us-proxy"
STATE_FILE = STATE_DIR / "proxy.state"

HEAD_TIMEOUT = 30.0
BODY_TIMEOUT = 60.0
UPSTREAM_TIMEOUT = 10.0
MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_CONNECT_ATTEMPTS = 5
RELAY_CHUNK = 65536

HOP_BY_HOP = {
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
}

SOCKS5_REPLIES = {
    1: "general SOCKS server failure",
    2: "connection not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


class ProxyServerError(RuntimeError):
    """Base error for the proxy server."""


class PortInUseError(ProxyServerError):
    """Raised when the listen address is already taken."""


class UpstreamError(ProxyServerError):
    """Raised when no upstream can serve a request."""


class Socks5Error(UpstreamError):
    """Raised when the SOCKS5 handshake fails."""


# ---------------------------------------------------------------------------
# request parsing helpers
# ---------------------------------------------------------------------------


class _Headers:
    def __init__(self, items: Sequence[Tuple[str, str]]) -> None:
        self._items = list(items)

    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        wanted = name.lower()
        for key, value in self._items:
            if key.lower() == wanted:
                return value
        return default

    def items(self) -> List[Tuple[str, str]]:
        return list(self._items)


@dataclass
class _Request:
    method: str
    target: str
    version: str
    headers: _Headers

    @property
    def is_connect(self) -> bool:
        return self.method == "CONNECT"


def _parse_request(raw: bytes) -> _Request:
    text = raw.decode("latin-1")
    lines = text.split("\r\n")
    request_line = lines[0].strip() if lines else ""
    parts = request_line.split()
    if len(parts) != 3:
        raise ValueError("Malformed request line")
    method, target, version = parts
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        name, separator, value = line.partition(":")
        if not separator:
            continue
        headers.append((name.strip(), value.strip()))
    return _Request(method.upper(), target, version, _Headers(headers))


def _split_host_port(value: str, default_port: int) -> Tuple[str, int]:
    """Split ``host``, ``host:port`` or ``[v6]:port`` (no DNS lookup)."""
    text = (value or "").strip()
    if not text:
        return "", default_port
    if text.startswith("["):
        host, _, rest = text.partition("]")
        host = host[1:]
        if rest.startswith(":"):
            _, _, port_text = rest.partition(":")
            try:
                return host, int(port_text)
            except ValueError:
                return host, default_port
        return host, default_port
    host, separator, port_text = text.rpartition(":")
    if separator and port_text.isdigit() and host:
        return host, int(port_text)
    return text, default_port


def _format_host_port(host: str, port: int) -> str:
    """Format ``host:port``, bracketing IPv6 literals."""
    formatted = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{formatted}:{port}"


# ---------------------------------------------------------------------------
# SOCKS5 client (RFC 1928)
# ---------------------------------------------------------------------------


def _encode_socks_destination(host: str, port: int) -> bytes:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        name = host.encode("idna")
        if len(name) > 255:
            raise Socks5Error(f"Host name too long for SOCKS5: {host!r}")
        payload = b"\x03" + bytes([len(name)]) + name
    else:
        payload = (b"\x01" if address.version == 4 else b"\x04") + address.packed
    return payload + struct.pack(">H", port)


async def socks5_connect(
    proxy_host: str,
    proxy_port: int,
    dest_host: str,
    dest_port: int,
    timeout: float = UPSTREAM_TIMEOUT,
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open a SOCKS5 tunnel to ``dest_host:dest_port``.

    The destination is sent as a DNS name (``socks5h`` semantics), so name
    resolution happens at the proxy, not locally.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy_host, proxy_port), timeout
        )
    except (OSError, asyncio.TimeoutError) as exc:
        raise Socks5Error(
            f"cannot reach SOCKS5 proxy {proxy_host}:{proxy_port}: {exc}"
        ) from exc
    try:
        writer.write(b"\x05\x01\x00")
        await asyncio.wait_for(writer.drain(), timeout)
        greeting = await asyncio.wait_for(reader.readexactly(2), timeout)
        if greeting != b"\x05\x00":
            raise Socks5Error("SOCKS5 proxy requires authentication")
        writer.write(b"\x05\x01\x00" + _encode_socks_destination(dest_host, dest_port))
        await asyncio.wait_for(writer.drain(), timeout)
        head = await asyncio.wait_for(reader.readexactly(4), timeout)
        if head[0] != 5:
            raise Socks5Error("SOCKS5 proxy replied with a non-SOCKS5 version")
        if head[1] != 0:
            raise Socks5Error(
                SOCKS5_REPLIES.get(head[1], f"SOCKS5 reply code {head[1]}")
            )
        address_type = head[3]
        if address_type == 1:
            await asyncio.wait_for(reader.readexactly(4), timeout)
        elif address_type == 4:
            await asyncio.wait_for(reader.readexactly(16), timeout)
        elif address_type == 3:
            length = (await asyncio.wait_for(reader.readexactly(1), timeout))[0]
            await asyncio.wait_for(reader.readexactly(length), timeout)
        else:
            raise Socks5Error(f"Unsupported SOCKS5 address type {address_type}")
        await asyncio.wait_for(reader.readexactly(2), timeout)
        return reader, writer
    except BaseException:
        writer.close()
        raise


# ---------------------------------------------------------------------------
# upstream candidates
# ---------------------------------------------------------------------------


@dataclass
class Upstream:
    kind: str  # "direct" | "http" | "socks"
    host: str
    port: int
    label: str


# ---------------------------------------------------------------------------
# server
# ---------------------------------------------------------------------------


class USProxyServer:
    """A single-threaded asyncio forward proxy in front of US egress options."""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        mode: str = "auto",
        pool: Optional[ProxyPool] = None,
        tor: Optional[TorBackend] = None,
        upstream_timeout: float = UPSTREAM_TIMEOUT,
        state_dir: str | Path = STATE_DIR,
    ) -> None:
        selected = (mode or "auto").strip().lower()
        if selected not in MODES:
            raise ValueError(
                f"Unknown upstream mode {mode!r}; expected one of {', '.join(sorted(MODES))}"
            )
        self.host = host
        self.port = int(port)
        self.mode = selected
        self.pool = pool
        self.tor = tor
        self.upstream_timeout = upstream_timeout
        self.state_dir = Path(state_dir).expanduser()
        self._server: Optional[asyncio.AbstractServer] = None
        self._started_at: Optional[float] = None

    # -- state file -------------------------------------------------------

    @property
    def state_file(self) -> Path:
        return self.state_dir / "proxy.state"

    @property
    def bound_address(self) -> Tuple[str, int]:
        if self._server is None or not self._server.sockets:
            return (self.host, self.port)
        address = self._server.sockets[0].getsockname()
        return (str(address[0]), int(address[1]))

    def write_state(self) -> None:
        if self._started_at is None:
            return
        host, port = self.bound_address
        payload = {
            "pid": os.getpid(),
            "host": host,
            "port": port,
            "mode": self.mode,
            "start_time": datetime.fromtimestamp(self._started_at).isoformat(
                timespec="seconds"
            ),
        }
        country = (
            getattr(self.pool, "country", None)
            or getattr(self.tor, "country", None)
            or "US"
        )
        if country != "US":
            payload["country"] = country
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(
                json.dumps(payload, indent=2) + "\n", encoding="utf-8"
            )
        except OSError:
            pass

    # -- lifecycle --------------------------------------------------------

    async def start(self) -> "USProxyServer":
        if self.mode in {"pool", "auto"} and self.pool is None:
            self.pool = ProxyPool()
        if self.mode in {"tor", "auto"} and self.tor is None:
            self.tor = TorBackend()
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        try:
            self._server = await asyncio.start_server(
                self._handle_client, self.host, self.port
            )
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                raise PortInUseError(
                    f"Address {self.host}:{self.port} is already in use. "
                    "Choose another port with --port <number>."
                ) from exc
            raise ProxyServerError(
                f"Could not bind {self.host}:{self.port}: {exc}"
            ) from exc
        self._started_at = time.time()
        self.write_state()
        return self

    async def serve_forever(self) -> None:
        if self._server is None:
            raise ProxyServerError("Server is not started")
        async with self._server:
            await self._server.serve_forever()

    async def close(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.close()
            try:
                await server.wait_closed()
            except (OSError, asyncio.TimeoutError):
                pass
        clear_state(self.state_file)

    async def __aenter__(self) -> "USProxyServer":
        return await self.start()

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.close()

    # -- connection handling ----------------------------------------------

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            try:
                head = await asyncio.wait_for(
                    reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT
                )
            except (
                asyncio.TimeoutError,
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
                ConnectionError,
                OSError,
            ):
                return

            try:
                request = _parse_request(head)
            except ValueError as exc:
                await self._send_error(writer, 400, "Bad Request", str(exc))
                return

            if request.is_connect:
                host, port = _split_host_port(request.target, 443)
                if not host:
                    await self._send_error(
                        writer, 400, "Bad Request", "CONNECT requires host:port"
                    )
                    return
                await self._handle_connect(request, host, port, reader, writer)
            else:
                await self._handle_http(request, reader, writer)
        except (ConnectionError, asyncio.CancelledError, OSError):
            pass
        finally:
            try:
                writer.close()
            except (OSError, RuntimeError):
                pass

    # -- CONNECT ----------------------------------------------------------

    async def _handle_connect(
        self,
        request: _Request,
        host: str,
        port: int,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        candidates = await self._candidates(host, port)
        if not candidates:
            await self._send_error(
                writer, 502, "Bad Gateway", self._unavailable_hint()
            )
            return

        failures: List[str] = []
        for upstream in candidates:
            try:
                up_reader, up_writer = await self._open_upstream(upstream, host, port)
            except Exception as exc:  # noqa: BLE001 - report and try the next one
                failures.append(f"{upstream.label}: {exc}")
                self._mark_upstream_failed(upstream)
                continue

            # Only announce success once the tunnel exists; failover after this
            # point is impossible because the client already believes it works.
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            tasks = (
                asyncio.create_task(self._pipe(reader, up_writer)),
                asyncio.create_task(self._pipe(up_reader, writer)),
            )
            try:
                _, pending = await asyncio.wait(
                    tasks, return_when=asyncio.FIRST_EXCEPTION
                )
                for task in pending:
                    task.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                try:
                    up_writer.close()
                except (OSError, RuntimeError):
                    pass
            return

        await self._send_error(
            writer,
            502,
            "Bad Gateway",
            (
                f"No upstream could reach {host}:{port}. " + " | ".join(failures)
                if failures
                else "No upstream available."
            ),
        )

    @staticmethod
    async def _pipe(
        source: asyncio.StreamReader, destination: asyncio.StreamWriter
    ) -> None:
        try:
            while True:
                chunk = await source.read(RELAY_CHUNK)
                if not chunk:
                    can_write_eof = getattr(destination, "can_write_eof", None)
                    if callable(can_write_eof) and can_write_eof():
                        try:
                            destination.write_eof()
                        except (OSError, RuntimeError):
                            pass
                    break
                destination.write(chunk)
                await destination.drain()
        except (ConnectionError, OSError):
            try:
                destination.close()
            except (OSError, RuntimeError):
                pass
            raise

    # -- plain HTTP -------------------------------------------------------

    async def _handle_http(
        self,
        request: _Request,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            host, port, path = self._http_target(request)
        except ValueError as exc:
            await self._send_error(writer, 400, "Bad Request", str(exc))
            return

        body = b""
        length_header = request.headers.get("content-length")
        if length_header:
            try:
                length = int(length_header)
            except ValueError:
                await self._send_error(writer, 400, "Bad Request", "Invalid Content-Length")
                return
            if length < 0 or length > MAX_BODY_BYTES:
                await self._send_error(
                    writer,
                    413,
                    "Payload Too Large",
                    f"Request bodies above {MAX_BODY_BYTES} bytes are not supported.",
                )
                return
            if length:
                try:
                    body = await asyncio.wait_for(reader.readexactly(length), BODY_TIMEOUT)
                except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
                    return

        candidates = await self._candidates(host, port)
        if not candidates:
            await self._send_error(writer, 502, "Bad Gateway", self._unavailable_hint())
            return

        failures: List[str] = []
        for upstream in candidates:
            try:
                up_reader, up_writer = await self._open_upstream(upstream, host, port)
            except Exception as exc:  # noqa: BLE001
                failures.append(f"{upstream.label}: {exc}")
                self._mark_upstream_failed(upstream)
                continue

            delivered = False
            try:
                request_head = self._build_http_head(request, upstream, host, port, path)
                up_writer.write(request_head)
                if body:
                    up_writer.write(body)
                await asyncio.wait_for(up_writer.drain(), self.upstream_timeout)
                await self._relay_response(up_reader, writer)
                delivered = True
            except Exception as exc:  # noqa: BLE001
                failures.append(f"{upstream.label}: {exc}")
                self._mark_upstream_failed(upstream)
            finally:
                try:
                    up_writer.close()
                except (OSError, RuntimeError):
                    pass
            if delivered:
                return

        await self._send_error(
            writer,
            502,
            "Bad Gateway",
            "Upstream request failed: " + " | ".join(failures),
        )

    def _http_target(self, request: _Request) -> Tuple[str, int, str]:
        target = request.target
        if target.startswith(("http://", "https://")):
            parsed = urllib.parse.urlsplit(target)
            if parsed.scheme.lower() == "https":
                raise ValueError("HTTPS URLs must use CONNECT")
            if not parsed.hostname:
                raise ValueError("Absolute URL without a host")
            port = parsed.port or 80
            path = urllib.parse.urlunsplit(
                ("", "", parsed.path or "/", parsed.query, "")
            )
            return parsed.hostname, port, path
        host_header = request.headers.get("host")
        if not host_header:
            raise ValueError("Request is missing a Host header")
        host, port = _split_host_port(host_header, 80)
        return host, port, target or "/"

    def _build_http_head(
        self,
        request: _Request,
        upstream: Upstream,
        host: str,
        port: int,
        path: str,
    ) -> bytes:
        # ``_open_upstream`` already established a CONNECT tunnel for HTTP
        # upstreams, so the peer socket talks directly to the origin server and
        # expects origin-form ``path``.
        target = path
        header_items = [
            (name, value)
            for name, value in request.headers.items()
            if name.lower() not in HOP_BY_HOP
        ]
        if not any(name.lower() == "host" for name, _ in header_items):
            formatted_host = (
                f"[{host}]" if ":" in host and not host.startswith("[") else host
            )
            header_items.append(
                ("Host", formatted_host if port == 80 else f"{formatted_host}:{port}")
            )
        header_items.append(("Connection", "close"))
        lines = [f"{request.method} {target} {request.version or 'HTTP/1.1'}"]
        lines.extend(f"{name}: {value}" for name, value in header_items)
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")

    async def _relay_response(
        self, up_reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        # Status line and headers are read in one go; a headerless response
        # ("HTTP/1.1 200 OK\r\n\r\n") still terminates on the same delimiter.
        head = await asyncio.wait_for(
            up_reader.readuntil(b"\r\n\r\n"), self.upstream_timeout
        )
        if not head.startswith(b"HTTP/"):
            raise UpstreamError("upstream did not send an HTTP response")
        try:
            writer.write(head)
            await writer.drain()
        except (ConnectionError, OSError):
            return
        # The forwarded request asked for ``Connection: close``, so the body
        # ends at EOF; chunked bodies are relayed verbatim.  Once the response
        # head reached the client the request cannot be retried.
        try:
            while True:
                chunk = await up_reader.read(RELAY_CHUNK)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        except (ConnectionError, OSError, asyncio.TimeoutError):
            return

    # -- upstream plumbing ------------------------------------------------

    async def _candidates(self, host: str, port: int) -> List[Upstream]:
        if self.mode == "direct":
            return [Upstream("direct", host, port, "direct")]

        candidates: List[Upstream] = []
        if self.mode == "tor":
            if self.tor is not None and self.tor.is_running():
                candidates.append(
                    Upstream("socks", "127.0.0.1", self.tor.socks_port, "tor")
                )
            return candidates

        if (
            self.mode == "auto"
            and self.tor is not None
            and self.tor.is_running()
        ):
            candidates.append(
                Upstream("socks", "127.0.0.1", self.tor.socks_port, "tor")
            )

        if self.pool is not None:
            if self.pool.size() == 0:
                # An empty pool triggers one sweep; overlapping requests wait
                # on the pool's lock and its cooldown keeps a burst of
                # failures from re-sweeping.  A slow or failing sweep must
                # degrade this request to a 502, never raise out of it.
                try:
                    await self.pool.ensure_ready()
                except Exception:  # noqa: BLE001 - pool failures degrade to a 502
                    pass
            try:
                proxies = self.pool.candidates(MAX_CONNECT_ATTEMPTS)
            except Exception:  # noqa: BLE001 - a broken pool is not fatal
                proxies = []
            for proxy in proxies:
                candidates.append(
                    Upstream("http", proxy.host, proxy.port, f"proxy {proxy.address}")
                )
        return candidates[:MAX_CONNECT_ATTEMPTS]

    def _unavailable_hint(self) -> str:
        socks_port = self.tor.socks_port if self.tor is not None else DEFAULT_SOCKS_PORT
        if self.mode == "tor":
            return (
                f"Tor is not running on 127.0.0.1:{socks_port}. Start it with "
                "'us-proxy tor start' or use --mode pool."
            )
        if self.mode == "auto":
            return (
                "Neither Tor nor the proxy pool has a usable US egress right now. "
                "Start Tor or refresh the pool and retry."
            )
        return "The proxy pool is empty. Refresh the pool and retry."

    async def _open_upstream(
        self, upstream: Upstream, host: str, port: int
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if upstream.kind == "direct":
            return await asyncio.wait_for(
                asyncio.open_connection(host, port), self.upstream_timeout
            )
        if upstream.kind == "socks":
            return await socks5_connect(
                upstream.host,
                upstream.port,
                host,
                port,
                timeout=self.upstream_timeout,
            )
        return await self._http_tunnel(upstream.host, upstream.port, host, port)

    async def _http_tunnel(
        self, proxy_host: str, proxy_port: int, host: str, port: int
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(proxy_host, proxy_port), self.upstream_timeout
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise UpstreamError(
                f"cannot reach proxy {proxy_host}:{proxy_port}: {exc}"
            ) from exc
        try:
            authority = _format_host_port(host, port)
            request = (
                f"CONNECT {authority} HTTP/1.1\r\n"
                f"Host: {authority}\r\n"
                "Proxy-Connection: keep-alive\r\n\r\n"
            )
            writer.write(request.encode("latin-1"))
            await asyncio.wait_for(writer.drain(), self.upstream_timeout)
            status_line = await asyncio.wait_for(
                reader.readline(), self.upstream_timeout
            )
            if not status_line:
                raise UpstreamError("upstream proxy closed the connection")
            text = status_line.decode("latin-1", "replace").strip()
            parts = text.split(None, 2)
            code = 0
            if len(parts) >= 2 and parts[1].isdigit():
                code = int(parts[1])
            if code != 200:
                hint = " (authentication required)" if code == 407 else ""
                raise UpstreamError(f"upstream proxy replied {code or text}{hint}")
            while True:
                line = await asyncio.wait_for(reader.readline(), self.upstream_timeout)
                if line in (b"\r\n", b"\n", b""):
                    break
            return reader, writer
        except BaseException:
            writer.close()
            raise

    def _mark_upstream_failed(self, upstream: Upstream) -> None:
        if self.pool is not None and upstream.kind == "http":
            self.pool.mark_failed((upstream.host, upstream.port))

    # -- responses --------------------------------------------------------

    async def _send_error(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        message: str,
    ) -> None:
        body = (message.rstrip() + "\n").encode("utf-8", "replace")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        )
        try:
            writer.write(head.encode("latin-1") + body)
            await writer.drain()
        except (ConnectionError, OSError):
            pass


# ---------------------------------------------------------------------------
# module helpers
# ---------------------------------------------------------------------------


def read_state(state_file: str | Path = STATE_FILE) -> Dict[str, Any]:
    """Read the proxy state file, returning ``{}`` when absent or invalid."""
    path = Path(state_file).expanduser()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def clear_state(state_file: str | Path = STATE_FILE) -> None:
    path = Path(state_file).expanduser()
    try:
        path.unlink()
    except OSError:
        pass


def run_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    mode: str = "auto",
    pool: Optional[ProxyPool] = None,
    tor: Optional[TorBackend] = None,
) -> None:
    """Blocking entry point used by the CLI."""

    async def main() -> None:
        server = USProxyServer(host=host, port=port, mode=mode, pool=pool, tor=tor)
        await server.start()
        try:
            await server.serve_forever()
        except asyncio.CancelledError:
            pass
        finally:
            await server.close()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
