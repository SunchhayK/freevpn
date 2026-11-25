"""Stdlib HTTP server & JSON API for the FreeVPN iPhone PWA web app."""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

from . import linux_gateway

__all__ = ["DEFAULT_WEB_PORT", "create_server", "run_gateway_server"]

DEFAULT_WEB_PORT = 8787
WEB_UI_DIR = Path(__file__).resolve().parent / "web_ui"

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/manifest+json; charset=utf-8",
    ".svg": "image/svg+xml",
}


class GatewayHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        gateway: linux_gateway.LinuxVpnGateway,
        *,
        auth_token: str = "",
    ) -> None:
        self.gateway = gateway
        self.auth_token = auth_token.strip()
        super().__init__(server_address, GatewayRequestHandler)


class GatewayRequestHandler(BaseHTTPRequestHandler):
    server: GatewayHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        # Keep container stdout concise.
        pass

    def _client_ip(self) -> str:
        cf_ip = (self.headers.get("CF-Connecting-IP") or "").strip()
        if cf_ip:
            return cf_ip
        xff = (self.headers.get("X-Forwarded-For") or "").strip()
        if xff:
            return xff.split(",")[0].strip()
        if self.client_address:
            return str(self.client_address[0]).strip()
        return ""

    def _attach_client_status(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        client_ip = self._client_ip()
        is_public = False
        if client_ip:
            try:
                is_public = bool(ipaddress.ip_address(client_ip).is_global)
            except ValueError:
                is_public = False
        vpn_ip = str(payload.get("ip") or "").strip()
        if is_public:
            client_protected: Optional[bool] = bool(
                payload.get("running") and vpn_ip and client_ip == vpn_ip
            )
        else:
            client_protected = None
        enriched = dict(payload)
        enriched["client_ip"] = client_ip
        enriched["client_is_public"] = is_public
        enriched["client_protected"] = client_protected
        return enriched

    def _send_json(self, payload: Dict[str, Any], status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, filename: str) -> None:
        target = (WEB_UI_DIR / filename).resolve()
        if target.parent != WEB_UI_DIR.resolve() or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        data = target.read_bytes()
        ctype = _CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authorized(self) -> bool:
        token = self.server.auth_token
        if not token:
            return True
        header = self.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            candidate = header[7:].strip()
            return hmac.compare_digest(candidate, token)
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        q_token = (query.get("token") or [""])[0]
        return bool(q_token) and hmac.compare_digest(q_token, token)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        if length > 65536:
            raise ValueError("Request body too large")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self._send_file("index.html")
            return
        if path in ("/style.css", "/app.js", "/manifest.json", "/icon.svg"):
            self._send_file(path.lstrip("/"))
            return

        if not path.startswith("/api/"):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if not self._authorized():
            self._send_json({"ok": False, "error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
            return

        gw = self.server.gateway
        try:
            if path == "/api/status":
                check_egress = (query.get("egress") or ["0"])[0] in ("1", "true", "yes")
                self._send_json(
                    self._attach_client_status(gw.status(check_egress=check_egress))
                )
            elif path == "/api/providers":
                self._send_json(gw.list_providers())
            elif path == "/api/countries":
                prov = (query.get("provider") or [None])[0]
                self._send_json(gw.list_countries(provider=prov))
            elif path == "/api/servers":
                country = (query.get("country") or ["US"])[0]
                prov = (query.get("provider") or [None])[0]
                limit = int((query.get("limit") or ["25"])[0])
                self._send_json(gw.list_servers(country=country, provider=prov, limit=limit))
            elif path == "/api/tailscale/status":
                self._send_json(gw.tailscale_status())
            elif path == "/api/wireguard/config":
                endpoint = (query.get("endpoint") or [None])[0]
                payload = gw.render_client_config(endpoint_host=endpoint)
                if (query.get("download") or ["0"])[0] in ("1", "true"):
                    body = payload["config"].encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header(
                        "Content-Disposition", 'attachment; filename="freevpn-iphone.conf"'
                    )
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self._send_json(payload)
            else:
                self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)
        except Exception as exc:
            self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if not self._authorized():
            self._send_json({"ok": False, "error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
            return

        gw = self.server.gateway
        try:
            body = self._read_json_body()
            if path == "/api/connect":
                res = gw.connect(
                    country=str(body.get("country") or "US"),
                    provider=body.get("provider") or None,
                    server_id=body.get("server_id") or None,
                    killswitch=body.get("killswitch"),
                    index=int(body.get("index") or 0),
                )
                self._send_json(self._attach_client_status(res))
            elif path == "/api/disconnect":
                if body.get("async"):
                    self._send_json(self._attach_client_status(gw.disconnect_async()))
                else:
                    self._send_json(self._attach_client_status(gw.disconnect()))
            elif path == "/api/rotate":
                res = gw.rotate(
                    country=body.get("country") or None,
                    provider=body.get("provider") or None,
                )
                self._send_json(self._attach_client_status(res))
            elif path == "/api/killswitch":
                enabled = bool(body.get("enabled", True))
                self._send_json(self._attach_client_status(gw.set_killswitch(enabled)))
            elif path == "/api/speedtest":
                self._send_json(gw.speedtest())
            elif path == "/api/tailscale/up":
                self._send_json(gw.tailscale_up())
            elif path == "/api/tailscale/logout":
                self._send_json(gw.tailscale_logout())
            else:
                self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)
        except Exception as exc:
            self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)


def create_server(
    gateway: linux_gateway.LinuxVpnGateway,
    *,
    host: str = "0.0.0.0",
    port: int = DEFAULT_WEB_PORT,
    auth_token: str = "",
) -> GatewayHTTPServer:
    return GatewayHTTPServer((host, int(port)), gateway, auth_token=auth_token)


def run_gateway_server(
    *,
    host: str = "0.0.0.0",
    port: int = DEFAULT_WEB_PORT,
    data_dir: str | Path = "/data",
    wg_port: int = linux_gateway.WG_DEFAULT_PORT,
    wg_tailscale_host: str = "",
    wg_lan_host: str = "",
    wg_public_host: str = "",
    auth_token: str = "",
    bootstrap: bool = True,
) -> None:
    gw = linux_gateway.LinuxVpnGateway(
        data_dir=data_dir,
        wg_port=wg_port,
        wg_lan_host=wg_lan_host or os.environ.get("FREEVPN_WG_LAN", ""),
        wg_public_host=wg_public_host or os.environ.get("FREEVPN_WG_PUBLIC", ""),
        wg_tailscale_host=wg_tailscale_host or os.environ.get("FREEVPN_WG_TAILSCALE", ""),
        ts_hostname=os.environ.get("FREEVPN_TS_HOSTNAME", linux_gateway.TS_DEFAULT_HOSTNAME),
    )
    if bootstrap:
        gw.bootstrap()
    srv = create_server(
        gw,
        host=host,
        port=port,
        auth_token=auth_token or os.environ.get("FREEVPN_TOKEN", ""),
    )
    print(f"FreeVPN gateway listening on http://{host}:{port} (WireGuard UDP :{wg_port})", flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
