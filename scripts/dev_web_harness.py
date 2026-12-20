#!/usr/bin/env python3
"""Dev-only harness: serve the real phone web app over a scripted gateway.

Not shipped (scripts/ is outside the package). It runs ``web_app`` on a
loopback port over a real :class:`LinuxVpnGateway` driven by the tests'
fake command runner, with the VPN state machine (connect / disconnect /
rotate / status / countries / servers / probes) replaced by a simulation,
so the PWA can be driven in a browser on a Mac where there is no ``wg``.

    python3 scripts/dev_web_harness.py --port 8799 --control-port 8798 [--token T]

A second loopback port takes control commands, e.g.::

    curl 'http://127.0.0.1:8798/set?connect_delay=3&phone_direct_active=1'
    curl 'http://127.0.0.1:8798/set?status_delay=20'      # slow /api/status
    curl 'http://127.0.0.1:8798/set?providers_delay=16'   # /api/providers times out
    curl 'http://127.0.0.1:8798/set?setup_version=2'      # force Phone Setup
    curl 'http://127.0.0.1:8798/down'                      # gateway goes away
    curl 'http://127.0.0.1:8798/up'                        # and comes back
    curl 'http://127.0.0.1:8798/state'
"""

from __future__ import annotations

import argparse
import http.server
import json
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from us_proxy import web_app  # noqa: E402

from test_gateway_devices import make_gateway  # noqa: E402

COUNTRIES: List[Dict[str, Any]] = [
    {"code": "US", "name": "United States", "region": "Americas", "cities": ["Seattle", "Dallas", "New York"],
     "providers": ["vpngate", "riseup"], "best_ping_ms": 48},
    {"code": "CA", "name": "Canada", "region": "Americas", "cities": ["Toronto"],
     "providers": ["vpngate"], "best_ping_ms": 95},
    {"code": "GB", "name": "United Kingdom", "region": "Europe", "cities": ["London"],
     "providers": ["vpngate", "vpnbook"], "best_ping_ms": 120},
    {"code": "DE", "name": "Germany", "region": "Europe", "cities": ["Frankfurt", "Berlin"],
     "providers": ["riseup"], "best_ping_ms": 180},
    {"code": "JP", "name": "Japan", "region": "Asia", "cities": ["Tokyo", "Osaka"],
     "providers": ["vpngate"], "best_ping_ms": 62},
    {"code": "SG", "name": "Singapore", "region": "Asia", "cities": [],
     "providers": ["vpngate"], "best_ping_ms": 0},
    {"code": "KH", "name": "Cambodia", "region": "Asia", "cities": ["Phnom Penh"],
     "providers": ["home"], "best_ping_ms": 3, "is_home": True},
]
PROVIDERS = [
    {"id": "vpngate", "name": "VPNGate", "server_count": 42},
    {"id": "riseup", "name": "RiseupVPN", "server_count": 6},
    {"id": "vpnbook", "name": "VPNBook", "server_count": 4},
]


class Sim:
    """Scripted VPN state; every knob is settable over the control port."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.knobs: Dict[str, Any] = {
            "connect_delay": 2.0,
            "disconnect_delay": 1.0,
            "status_delay": 0.0,
            "countries_delay": 0.0,
            "providers_delay": 0.0,
            "connect_fail": "",
            "phone_direct_active": False,
            "relay_profile_outdated": False,
            "setup_version": 1,
            "tunnel_connected": False,
            "never_settle": False,
        }
        self.st: Dict[str, Any] = {
            "running": False, "connecting": False, "disconnecting": False,
            "country": "", "country_name": "", "provider": "", "provider_name": "",
            "ip": "", "server": "", "hostname": "", "city": "",
            "bytes_in": 0, "bytes_out": 0, "killswitch": True, "error": "",
            "auto_provider": True, "requested_provider": None,
        }

    def set(self, key: str, raw: str) -> None:
        cur = self.knobs.get(key)
        val: Any
        if isinstance(cur, bool):
            val = raw.lower() in ("1", "true", "yes", "on")
        elif isinstance(cur, (int, float)) and not isinstance(cur, bool):
            val = type(cur)(float(raw)) if isinstance(cur, float) else int(float(raw))
        else:
            val = raw
        self.knobs[key] = val

    def status(self) -> Dict[str, Any]:
        with self.lock:
            st = dict(self.st)
            if st["running"]:
                self.st["bytes_in"] += 180_000
                self.st["bytes_out"] += 21_000
        k = self.knobs
        st.update({
            "phone_direct_active": bool(k["phone_direct_active"]),
            "tunnel_connected": bool(k["tunnel_connected"]),
            "relay_profile_outdated": bool(k["relay_profile_outdated"]),
            "setup_version": int(k["setup_version"]),
            "ping_ms": 48 if st["running"] else None,
        })
        return st

    def _finish(self, delay: float, fn: Any) -> None:
        def run() -> None:
            time.sleep(delay)
            if self.knobs["never_settle"]:
                return
            with self.lock:
                fn()
        threading.Thread(target=run, daemon=True).start()

    def connect(self, country: str, provider: Optional[str]) -> Dict[str, Any]:
        c = next((x for x in COUNTRIES if x["code"] == country), COUNTRIES[0])
        with self.lock:
            self.st.update({"connecting": True, "disconnecting": False, "error": "", "country": c["code"],
                            "country_name": c["name"]})
        pinned = provider not in (None, "", "auto", "all")
        prov = provider if pinned else (c["providers"][0] if c["providers"] else "vpngate")

        def done() -> None:
            fail = self.knobs["connect_fail"]
            if fail:
                self.st.update({"connecting": False, "running": False, "error": fail})
                return
            n = int(time.time()) % 200 + 20
            self.st.update({
                "connecting": False, "running": True, "provider": prov,
                "provider_name": next((p["name"] for p in PROVIDERS if p["id"] == prov), prov),
                "ip": f"203.0.113.{n}", "server": f"203.0.113.{n}", "hostname": f"vpn{n}.example.net",
                "city": (c["cities"] or [""])[0], "auto_provider": not pinned,
                "requested_provider": prov if pinned else None,
            })
        self._finish(float(self.knobs["connect_delay"]), done)
        return self.status()

    def disconnect(self) -> Dict[str, Any]:
        with self.lock:
            self.st.update({"disconnecting": True, "connecting": False})

        def done() -> None:
            self.st.update({"disconnecting": False, "running": False, "ip": "", "server": "", "hostname": "",
                            "city": "", "provider": "", "provider_name": ""})
        self._finish(float(self.knobs["disconnect_delay"]), done)
        return self.status()


class DevGateway:
    """Real gateway for setup, devices, history, ... with the VPN simulated."""

    def __init__(self, real: Any, sim: Sim) -> None:
        self._real = real
        self._sim = sim

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    def _sync(self) -> None:
        self._real.setup_version = int(self._sim.knobs["setup_version"])

    def status(self, check_egress: bool = False) -> Dict[str, Any]:
        time.sleep(float(self._sim.knobs["status_delay"]))
        self._sync()
        st = self._sim.status()
        st.update(self._real.relay_status())
        st["relay_ready"] = True
        return st

    def relay_config(self, public_origin: str = "") -> Dict[str, Any]:
        self._sync()
        cfg = self._real.relay_config(public_origin)
        cfg["ready"] = True
        return cfg

    def list_providers(self) -> Dict[str, Any]:
        time.sleep(float(self._sim.knobs["providers_delay"]))
        return {"ok": True, "providers": PROVIDERS}

    def list_countries(self, *, provider: Optional[str] = None) -> Dict[str, Any]:
        time.sleep(float(self._sim.knobs["countries_delay"]))
        rows = [dict(c) for c in COUNTRIES if not provider or provider in c["providers"]]
        for r in rows:
            r["servers"] = 5
            r["best_provider"] = r["providers"][0] if r["providers"] else None
        return {"ok": True, "countries": rows}

    def _servers(self, country: str, provider: Optional[str]) -> List[Dict[str, Any]]:
        c = next((x for x in COUNTRIES if x["code"] == country), COUNTRIES[0])
        out = []
        for i, prov in enumerate(c["providers"]):
            if provider and prov != provider:
                continue
            for j in range(3):
                out.append({"id": f"{prov}-{country}-{j}", "provider": prov, "provider_name": prov,
                            "hostname": f"{prov}{j}.{country.lower()}.example.net", "ip": f"198.51.100.{i * 10 + j}",
                            "proto": "udp", "port": 1194, "ping_ms": 40 + 50 * j + 30 * i,
                            "city": (c["cities"] or [""])[j % max(1, len(c["cities"]))] if c["cities"] else ""})
        return out

    def _latency(self, country: str, provider: Optional[str]) -> Dict[str, Any]:
        servers = self._servers(country, provider)
        provs: Dict[str, Dict[str, Any]] = {}
        for s in servers:
            p = provs.setdefault(s["provider"], {"id": s["provider"], "name": s["provider"], "servers": 0,
                                                 "best_ping_ms": s["ping_ms"]})
            p["servers"] += 1
            p["best_ping_ms"] = min(p["best_ping_ms"], s["ping_ms"])
        return {"ok": True, "servers": servers, "providers": sorted(provs.values(), key=lambda p: p["best_ping_ms"])}

    def list_servers(self, *, country: str = "US", provider: Optional[str] = None, limit: int = 25,
                     probe: bool = False) -> Dict[str, Any]:
        return self._latency(country, provider)

    def probe_country(self, country: str, *, provider: Optional[str] = None, force: bool = True) -> Dict[str, Any]:
        return self._latency(country, provider)

    def probe_countries(self, *, countries: Any = None, force: bool = False) -> Dict[str, Any]:
        return self.list_countries()

    def connect_async(self, *, country: str = "US", provider: Any = None, server_id: Any = None,
                      killswitch: Any = None, index: int = 0) -> Dict[str, Any]:
        return self._sim.connect(country, provider)

    connect = connect_async

    def disconnect_async(self) -> Dict[str, Any]:
        return self._sim.disconnect()

    disconnect = disconnect_async

    def rotate_async(self, *, country: Any = None, provider: Any = None) -> Dict[str, Any]:
        st = self._sim.st
        return self._sim.connect(country or st.get("country") or "US", provider or st.get("provider"))

    rotate = rotate_async

    def set_killswitch(self, enabled: bool) -> Dict[str, Any]:
        self._sim.st["killswitch"] = bool(enabled)
        return self.status()

    def prepare_phone(self, *args: Any, **kwargs: Any) -> Dict[str, Any]:
        return {"ok": True, "started": False}

    def speedtest(self, timeout: float = 15.0) -> Dict[str, Any]:
        time.sleep(1.0)
        return {"ok": True, "download_mbps": 42.1, "latency_ms": 51, "country_code": self._sim.st.get("country")}


class Harness:
    def __init__(self, port: int, token: str, data_dir: str) -> None:
        self.port = port
        self.token = token
        real, _runner = make_gateway(data_dir, relay_host="relay.example.com", relay_cert=_touch(data_dir, "r.crt"),
                                     relay_key_file=_touch(data_dir, "r.key"))
        real.bootstrap()
        self.sim = Sim()
        self.gw = DevGateway(real, self.sim)
        self.srv: Optional[Any] = None

    def up(self) -> None:
        if self.srv is not None:
            return
        self.srv = web_app.create_server(self.gw, host="127.0.0.1", port=self.port, auth_token=self.token)  # type: ignore[arg-type]
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def down(self) -> None:
        if self.srv is None:
            return
        self.srv.shutdown()
        self.srv.server_close()
        self.srv = None


def _touch(tmp: str, name: str) -> Path:
    p = Path(tmp) / "certs" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("-----BEGIN-----\n", encoding="utf-8")
    return p


def control_server(h: Harness, port: int) -> http.server.ThreadingHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            u = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(u.query)
            if u.path == "/set":
                for key, vals in q.items():
                    h.sim.set(key, vals[0])
            elif u.path == "/down":
                h.down()
            elif u.path == "/up":
                h.up()
            elif u.path == "/reset":
                h.sim.__init__()  # type: ignore[misc]
            body = json.dumps({"knobs": h.sim.knobs, "status": h.sim.st, "up": h.srv is not None}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=8799)
    ap.add_argument("--control-port", type=int, default=8798)
    ap.add_argument("--token", default="")
    args = ap.parse_args()
    data_dir = tempfile.mkdtemp(prefix="freevpn-dev-harness-")
    h = Harness(args.port, args.token, data_dir)
    h.up()
    ctl = control_server(h, args.control_port)
    print(f"web http://127.0.0.1:{args.port}/  control http://127.0.0.1:{args.control_port}/state", flush=True)
    try:
        ctl.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        h.down()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
