"""``us-proxy gateway-admin``: manage a running Linux gateway over its HTTP API.

Talks to the gateway web app (``us-proxy gateway`` / Docker) with the same
bearer token as the phone PWA, so devices, session history, data usage,
schedules and favorites can be managed from a terminal::

    export FREEVPN_URL=http://nas:8787 FREEVPN_TOKEN=...   # or --token-file ~/.freevpn-token
    us-proxy gateway-admin devices list
    us-proxy gateway-admin status
    us-proxy gateway-admin connect -c KH             # Home Server exit (Cambodia)
    us-proxy gateway-admin connect --provider home
    us-proxy gateway-admin disconnect
    us-proxy gateway-admin devices add "Pixel 8" --qr
    us-proxy gateway-admin history --limit 20
    us-proxy gateway-admin schedule set --auto-rotate 60 --quiet 23:00-07:00
    us-proxy gateway-admin pair --origin https://vpn.example.com

``--url`` defaults to ``$FREEVPN_URL`` (else ``http://127.0.0.1:8787``). The
token comes from ``--token-file PATH`` (a 0600 file holding just the token),
else ``$FREEVPN_TOKEN``; ``--token SECRET`` works too but shows the secret to
every local user via ``ps`` and your shell history, so it warns.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

__all__ = ["register", "GatewayAdminError", "api_request"]

DEFAULT_URL = "http://127.0.0.1:8787"


class GatewayAdminError(RuntimeError):
    """Raised when the gateway API is unreachable or answers with an error."""


class _NoRedirectWithCredentials(urllib.request.HTTPRedirectHandler):
    """urllib re-sends ``Authorization`` to a redirect target, even https->http.

    A gateway never redirects, so a 3xx means a wrong URL or a hostile hop:
    stop rather than hand the bearer token to whoever answered.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if req.has_header("Authorization"):
            raise GatewayAdminError(
                f"Gateway redirected to {newurl}; refusing to follow with credentials "
                "(check --url / FREEVPN_URL)"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_NoRedirectWithCredentials())
_warned_plain_http = False


def _warn_plain_http(base_url: str, token: str) -> None:
    """Once per process: the token is about to cross the network unencrypted."""
    global _warned_plain_http
    if _warned_plain_http or not token:
        return
    parsed = urllib.parse.urlparse(base_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "http" or host in ("localhost", "127.0.0.1", "::1"):
        return
    _warned_plain_http = True
    print(
        f"gateway-admin: warning: sending the token to {host} over plain http; "
        "use https:// (e.g. a Cloudflare Tunnel) outside your LAN",
        file=sys.stderr,
    )


def api_request(
    base_url: str,
    path: str,
    *,
    token: str = "",
    body: Optional[Dict[str, Any]] = None,
    query: Optional[Dict[str, Any]] = None,
    timeout: float = 20.0,
    raw: bool = False,
) -> Any:
    """GET (``body is None``) or POST JSON to the gateway; return decoded JSON (or bytes)."""
    if urllib.parse.urlparse(base_url).scheme not in ("http", "https"):
        raise GatewayAdminError(f"Invalid gateway URL {base_url!r}: use http://host:port")
    url = base_url.rstrip("/") + path
    if query:
        url += "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
    data = json.dumps(body).encode("utf-8") if body is not None else None
    try:
        req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
    except ValueError as exc:  # e.g. --url without http://
        raise GatewayAdminError(f"Invalid gateway URL {base_url!r}: {exc}") from None
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
        _warn_plain_http(base_url, token)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            payload = resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        try:
            detail = json.loads(detail).get("error") or detail
        except (ValueError, AttributeError):
            pass
        raise GatewayAdminError(f"HTTP {exc.code}: {detail}") from None
    except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
        raise GatewayAdminError(f"Cannot reach gateway at {base_url}: {exc}") from None
    if raw:
        return payload
    try:
        result = json.loads(payload.decode("utf-8"))
    except ValueError:  # includes UnicodeDecodeError
        raise GatewayAdminError(f"Gateway at {base_url} returned a non-JSON response") from None
    if isinstance(result, dict) and result.get("ok") is False:
        raise GatewayAdminError(str(result.get("error") or "Gateway reported an error"))
    return result


def _fmt_bytes(value: Any) -> str:
    size = float(value or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"  # pragma: no cover - loop always returns


def _fmt_duration(seconds: Any) -> str:
    secs = int(seconds or 0)
    hours, rem = divmod(secs, 3600)
    return f"{hours}h{rem // 60:02d}m" if hours else f"{rem // 60}m{rem % 60:02d}s"


def _call(args: argparse.Namespace, path: str, **kwargs: Any) -> Any:
    return api_request(args.url, path, token=args.token, **kwargs)


def _emit(args: argparse.Namespace, payload: Any, text: str) -> None:
    print(json.dumps(payload, indent=2) if args.json else text)


# -- connection --------------------------------------------------------------


def _status_text(data: Dict[str, Any]) -> str:
    home = data.get("home_exit") or {}
    if data.get("running"):
        where = data.get("country_name") or data.get("country") or "?"
        city = data.get("city") or ""
        via = data.get("provider_name") or data.get("provider") or "?"
        lines = [
            f"Connected: {where}{f' ({city})' if city else ''} via {via}",
            f"Exit IP:   {data.get('ip') or 'unknown'}",
            f"Mode:      {data.get('mode') or 'vpn'}",
            f"Traffic:   {_fmt_bytes(data.get('bytes_in'))} down / {_fmt_bytes(data.get('bytes_out'))} up",
        ]
        if data.get("egress_detail"):
            lines.append(f"Note:      {data['egress_detail']}")
    elif data.get("connecting"):
        lines = [f"Connecting: {data.get('status_detail') or data.get('country') or ''}".rstrip()]
    elif data.get("disconnecting"):
        lines = ["Disconnecting..."]
    else:
        lines = ["Disconnected"]
    if data.get("error"):
        lines.append(f"Error:     {data['error']}")
    if home.get("available"):
        place = home.get("country_name") or home.get("country")
        if home.get("city"):
            place = f"{home['city']}, {place}"
        lines.append(f"Home exit: {place} ({home.get('ip') or 'ip unknown'}) - connect -c {home.get('country')}")
    elif home and not home.get("enabled"):
        lines.append("Home exit: off (FREEVPN_HOME_ENABLE=0)")
    return "\n".join(lines)


def _status(args: argparse.Namespace) -> Any:
    data = _call(args, "/api/status")
    _emit(args, data, _status_text(data))


def _connect(args: argparse.Namespace) -> Any:
    # No country means US, except with --provider home, which always exits
    # in the home server's own country.
    body: Dict[str, Any] = {"async": bool(args.background)}
    for key, value in (("country", args.country), ("provider", args.provider), ("server_id", args.server)):
        if value:
            body[key] = value
    # A synchronous connect can take a while (latency probes + OpenVPN dial).
    data = _call(args, "/api/connect", body=body, timeout=args.timeout)
    if not args.json and not data.get("running") and data.get("error"):
        raise GatewayAdminError(str(data["error"]))
    _emit(args, data, _status_text(data))


def _disconnect(args: argparse.Namespace) -> Any:
    data = _call(args, "/api/disconnect", body={})
    _emit(args, data, _status_text(data))


# -- devices -----------------------------------------------------------------


def _devices_list(args: argparse.Namespace) -> Any:
    data = _call(args, "/api/devices")
    lines = [f"{'ID':<10} {'NAME':<20} {'ADDRESS':<13} {'STATE':<8} {'RX':>9} {'TX':>9}"]
    for d in data.get("devices", []):
        lines.append(
            f"{d['id']:<10} {str(d['name'])[:20]:<20} {d['address']:<13} "
            f"{'online' if d.get('online') else 'offline':<8} "
            f"{_fmt_bytes(d.get('rx_bytes')):>9} {_fmt_bytes(d.get('tx_bytes')):>9}"
        )
    _emit(args, data, "\n".join(lines))


def _print_config(args: argparse.Namespace, data: Dict[str, Any]) -> None:
    if args.output:
        # The config holds a private key: create it 0600 from the start
        # instead of chmod-ing after a world-readable write.
        try:
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(data["config"])
            os.chmod(args.output, 0o600)  # pre-existing file keeps its old mode otherwise
        except OSError as exc:
            raise GatewayAdminError(f"Cannot write {args.output}: {exc}") from None
        print(f"Wrote {args.output}")
    elif args.json:
        print(json.dumps(data, indent=2))
    else:
        print(data["config"], end="")
    if getattr(args, "qr", False) and not args.json:
        from .. import qr

        try:
            print(qr.render_ansi(qr.encode(data["config"], level="L")))
        except qr.QrError:
            print("(QR unavailable for this config; use the file instead)", file=sys.stderr)


def _devices_add(args: argparse.Namespace) -> Any:
    data = _call(args, "/api/devices", body={"name": args.name, "endpoint": args.endpoint or None})
    if not args.json:
        dev = data["device"]
        print(f"Added {dev['name']} ({dev['id']}) at {dev['address']}", file=sys.stderr)
    _print_config(args, data)


def _devices_remove(args: argparse.Namespace) -> Any:
    data = _call(args, "/api/devices/remove", body={"id": args.id})
    _emit(args, data, f"Removed device {args.id}")


def _devices_rename(args: argparse.Namespace) -> Any:
    data = _call(args, "/api/devices/rename", body={"id": args.id, "name": args.name})
    _emit(args, data, f"Renamed {args.id} to {data['device']['name']}")


def _devices_config(args: argparse.Namespace) -> Any:
    data = _call(args, "/api/devices/config", query={"id": args.id, "endpoint": args.endpoint or None})
    _print_config(args, data)


# -- history / usage ---------------------------------------------------------


def _history_show(args: argparse.Namespace) -> Any:
    import time as _time

    data = _call(args, "/api/history", query={"limit": args.limit})
    lines = [f"{'STARTED':<17} {'COUNTRY':<7} {'PROVIDER':<15} {'DURATION':>9} {'RX':>9} {'TX':>9}  END"]
    for s in data.get("sessions", []):
        started = _time.strftime("%Y-%m-%d %H:%M", _time.localtime(float(s.get("started_at") or 0)))
        lines.append(
            f"{started:<17} {s.get('country') or '':<7} {str(s.get('provider') or '')[:15]:<15} "
            f"{_fmt_duration(s.get('duration_s')):>9} {_fmt_bytes(s.get('rx_bytes')):>9} "
            f"{_fmt_bytes(s.get('tx_bytes')):>9}  {s.get('end_reason') or 'active'}"
        )
    t = data.get("totals", {})
    lines.append(
        f"{t.get('sessions', 0)} sessions, {_fmt_duration(t.get('duration_s'))}, "
        f"{_fmt_bytes(t.get('rx_bytes'))} down / {_fmt_bytes(t.get('tx_bytes'))} up"
    )
    _emit(args, data, "\n".join(lines))


def _history_clear(args: argparse.Namespace) -> Any:
    _emit(args, _call(args, "/api/history/clear", body={}), "History cleared")


def _usage_show(args: argparse.Namespace) -> Any:
    data = _call(args, "/api/usage", query={"days": args.days})
    lines = [
        f"Today: {_fmt_bytes(data['today']['rx'])} down / {_fmt_bytes(data['today']['tx'])} up",
        f"Month: {_fmt_bytes(data['month']['rx'])} down / {_fmt_bytes(data['month']['tx'])} up",
    ]
    lines += [
        f"  {d['date']}  {_fmt_bytes(d['rx']):>9} {_fmt_bytes(d['tx']):>9}"
        for d in data.get("by_day", [])
        if d.get("rx") or d.get("tx")
    ]
    _emit(args, data, "\n".join(lines))


# -- schedule / favorites ----------------------------------------------------


def _schedule_text(data: Dict[str, Any]) -> str:
    ac, qh = data["auto_connect"], data["quiet_hours"]
    rot = data["auto_rotate_minutes"]
    return "\n".join(
        [
            f"Auto-rotate:  {f'every {rot} min' if rot else 'off'}",
            "Auto-connect: "
            + (f"on ({ac['country']}, {ac.get('provider') or 'auto'})" if ac["enabled"] else "off"),
            "Quiet hours:  " + (f"{qh['start']}-{qh['end']}" if qh["enabled"] else "off"),
        ]
        # Older gateways do not report phone auto-connect.
        + (
            ["Phone auto-connect: " + ("on" if data["auto_connect_on_client"] else "off")]
            if "auto_connect_on_client" in data
            else []
        )
    )


def _schedule_show(args: argparse.Namespace) -> Any:
    data = _call(args, "/api/schedule")
    _emit(args, data, _schedule_text(data))


def _schedule_set(args: argparse.Namespace) -> Any:
    patch: Dict[str, Any] = {}
    if args.auto_rotate is not None:
        patch["auto_rotate_minutes"] = args.auto_rotate
    ac: Dict[str, Any] = {}
    if args.auto_connect is not None:
        ac["enabled"] = args.auto_connect == "on"
    if args.country:
        ac["country"] = args.country
    if args.provider:
        ac["provider"] = args.provider
    if ac:
        patch["auto_connect"] = ac
    if getattr(args, "phone_auto_connect", None) is not None:
        patch["auto_connect_on_client"] = args.phone_auto_connect == "on"
    if args.quiet is not None:
        if args.quiet == "off":
            patch["quiet_hours"] = {"enabled": False}
        else:
            start, sep, end = args.quiet.partition("-")
            if not sep:
                raise GatewayAdminError("--quiet takes HH:MM-HH:MM or off")
            patch["quiet_hours"] = {"enabled": True, "start": start, "end": end}
    if not patch:
        raise GatewayAdminError("Nothing to change; see gateway-admin schedule set --help")
    data = _call(args, "/api/schedule", body=patch)
    _emit(args, data, _schedule_text(data))


def _favorites_text(data: Dict[str, Any]) -> str:
    items = data.get("favorites", [])
    if not items:
        return "No favorites."
    return "\n".join(f"{f['country']:<3} {f.get('provider') or 'auto':<15} {f['label']}" for f in items)


def _favorites_list(args: argparse.Namespace) -> Any:
    data = _call(args, "/api/favorites")
    _emit(args, data, _favorites_text(data))


def _favorites_change(args: argparse.Namespace) -> Any:
    body: Dict[str, Any] = {"action": args.fav_action, "country": args.country, "provider": args.provider}
    if getattr(args, "label", None):
        body["label"] = args.label
    data = _call(args, "/api/favorites", body=body)
    _emit(args, data, _favorites_text(data))


# -- phone pairing -----------------------------------------------------------


def _is_loopback_url(url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return host in ("localhost", "::1") or host.startswith("127.")


def _pair(args: argparse.Namespace) -> Any:
    body: Dict[str, Any] = {"ttl": args.ttl}
    if args.origin:
        body["origin"] = args.origin.rstrip("/")
    data = _call(args, "/api/pair", body=body)
    if args.json:
        print(json.dumps(data, indent=2))
        return
    minutes, seconds = divmod(int(data.get("ttl") or 0), 60)
    expires = f"{minutes}m{seconds:02d}s" if seconds else f"{minutes} min"
    print("Scan with your phone camera to finish setup (no typing):")
    if not args.no_qr:
        from .. import qr

        try:
            print(qr.render_ansi(qr.encode(data["pair_url"], level="M")))
        except qr.QrError:
            print("(QR unavailable for this link; open it on the phone instead)", file=sys.stderr)
    print(data["pair_url"])
    print(f"One-time link, expires in {expires}.")
    if _is_loopback_url(data["pair_url"]):
        print(
            "Warning: this link points at localhost, so a phone cannot open it. "
            "Pass --origin https://your-public-url (or set FREEVPN_PUBLIC_URL on the gateway).",
            file=sys.stderr,
        )


# -- argparse ----------------------------------------------------------------


# Windows reports every file as 0o666/0o444 (only the read-only bit exists), so
# the "others can read it" refusal would reject every token file there.
_CHECK_TOKEN_FILE_MODE = os.name != "nt"


def _read_token_file(path: str) -> str:
    """The token in ``path`` (first non-comment line); refused when others can read it."""
    target = Path(path).expanduser()
    try:
        mode = stat.S_IMODE(target.stat().st_mode)
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise GatewayAdminError(f"cannot read token file {target}: {exc}") from None
    if _CHECK_TOKEN_FILE_MODE and mode & 0o077:
        raise GatewayAdminError(
            f"token file {target} is readable by other users (mode {mode:04o}); run: chmod 600 {target}"
        )
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            return line
    raise GatewayAdminError(f"token file {target} is empty")


def _resolve_token(args: argparse.Namespace) -> str:
    """--token-file, else --token (warned: visible in ps / history), else $FREEVPN_TOKEN."""
    token_file = getattr(args, "token_file", None)
    if token_file:
        return _read_token_file(token_file)
    token = getattr(args, "token", None)
    if token is not None:
        if token:
            print(
                "gateway-admin: warning: --token puts the admin token in the process list (ps) "
                "and shell history; prefer --token-file or the FREEVPN_TOKEN environment variable",
                file=sys.stderr,
            )
        return token
    return os.environ.get("FREEVPN_TOKEN", "")


def _run(handler: Any) -> Any:
    def _wrapped(args: argparse.Namespace) -> int:
        try:
            args.token = _resolve_token(args)
            handler(args)
        except GatewayAdminError as exc:
            print(f"gateway-admin: {exc}", file=sys.stderr)
            return 1
        return 0

    return _wrapped


def _need_sub(parser: argparse.ArgumentParser) -> Any:
    def _help(args: argparse.Namespace) -> int:
        parser.print_help()
        return 1

    return _help


def register(subparsers: "argparse._SubParsersAction") -> None:
    admin = subparsers.add_parser(
        "gateway-admin",
        help="manage a running Linux gateway (devices, history, schedule) over HTTP",
        description="Manage a running FreeVPN Linux gateway through its HTTP API.",
    )
    admin.add_argument(
        "--url",
        default=os.environ.get("FREEVPN_URL", DEFAULT_URL),
        help="gateway web app URL (default: $FREEVPN_URL or %s)" % DEFAULT_URL,
    )
    admin.add_argument(
        "--token",
        default=None,
        help="API bearer token (default: $FREEVPN_TOKEN); visible in ps, prefer --token-file",
    )
    admin.add_argument(
        "--token-file",
        default="",
        metavar="PATH",
        help="read the bearer token from this file (must be mode 0600)",
    )
    admin.add_argument("--json", action="store_true", help="print raw JSON responses")
    admin.set_defaults(func=_need_sub(admin))
    sub = admin.add_subparsers(dest="admin_command")

    # connection
    sub.add_parser("status", help="show the gateway connection and Home Server exit").set_defaults(
        func=_run(_status)
    )
    conn = sub.add_parser(
        "connect",
        help="connect the gateway to a country or provider (e.g. -c KH for the Home Server exit)",
        description="Connect the gateway. Auto mode picks the fastest provider; the home "
        "server's own country (or --provider home) uses the Home Server exit.",
    )
    conn.add_argument("-c", "--country", default="", help="country code or name (default: US)")
    conn.add_argument("-p", "--provider", default="", help="provider id: auto, home, riseup, vpngate, ...")
    conn.add_argument("--server", default="", help="exact server id from the gateway's server list")
    conn.add_argument(
        "--background", action="store_true",
        help="return at once and let the gateway connect in the background",
    )
    conn.add_argument(
        "--timeout", type=float, default=120.0,
        help="seconds to wait for a synchronous connect (default: %(default)s)",
    )
    conn.set_defaults(func=_run(_connect))
    sub.add_parser("disconnect", help="disconnect the gateway VPN or Home Server exit").set_defaults(
        func=_run(_disconnect)
    )

    # devices
    devices = sub.add_parser("devices", help="list, add, remove or rename WireGuard devices")
    devices.set_defaults(func=_run(_devices_list))
    dsub = devices.add_subparsers(dest="devices_command")
    dsub.add_parser("list", help="list devices with live handshake/traffic").set_defaults(
        func=_run(_devices_list)
    )
    for name, help_text, handler in (
        ("add", "create a device and print its WireGuard config", _devices_add),
        ("config", "print an existing device's WireGuard config", _devices_config),
    ):
        p = dsub.add_parser(name, help=help_text)
        p.add_argument("name" if name == "add" else "id", help="device name" if name == "add" else "device id")
        p.add_argument("--endpoint", default="", help="WireGuard endpoint host[:port] for the config")
        p.add_argument("-o", "--output", default="", help="write the .conf to this file")
        p.add_argument("--qr", action="store_true", help="also print a terminal QR code")
        p.set_defaults(func=_run(handler))
    rm = dsub.add_parser("remove", help="delete a device and revoke its peer")
    rm.add_argument("id")
    rm.set_defaults(func=_run(_devices_remove))
    rn = dsub.add_parser("rename", help="rename a device")
    rn.add_argument("id")
    rn.add_argument("name")
    rn.set_defaults(func=_run(_devices_rename))

    # history + usage
    history = sub.add_parser("history", help="show VPN session history (or 'history clear')")
    history.add_argument("--limit", type=int, default=50, help="sessions to show (default: %(default)s)")
    history.set_defaults(func=_run(_history_show))
    hsub = history.add_subparsers(dest="history_command")
    hsub.add_parser("clear", help="forget finished sessions").set_defaults(func=_run(_history_clear))

    usage = sub.add_parser("usage", help="show today/month data usage and the daily breakdown")
    usage.add_argument("--days", type=int, default=30, help="days of breakdown (default: %(default)s)")
    usage.set_defaults(func=_run(_usage_show))

    # schedule
    schedule = sub.add_parser("schedule", help="show or change auto-rotate, auto-connect and quiet hours")
    schedule.set_defaults(func=_run(_schedule_show))
    ssub = schedule.add_subparsers(dest="schedule_command")
    ssub.add_parser("show", help="print the schedule").set_defaults(func=_run(_schedule_show))
    sset = ssub.add_parser("set", help="change any subset of schedule fields")
    sset.add_argument("--auto-rotate", type=int, metavar="MINUTES", help="rotate every N minutes (0 = off)")
    sset.add_argument("--auto-connect", choices=("on", "off"), help="connect at gateway boot")
    sset.add_argument("--country", default="", help="auto-connect country code")
    sset.add_argument("--provider", default="", help="auto-connect provider (or 'auto')")
    sset.add_argument("--quiet", metavar="HH:MM-HH:MM|off", help="quiet hours that pause auto-rotate")
    sset.add_argument(
        "--phone-auto-connect",
        choices=("on", "off"),
        help="start the VPN when a phone turns on its Quick Tunnel",
    )
    sset.set_defaults(func=_run(_schedule_set))

    # pairing
    pair = sub.add_parser(
        "pair",
        help="print a one-time magic link + QR that sets up a phone with no typing",
        description="Create a short-lived, single-use pairing link. Opening it on a phone "
        "unlocks the FreeVPN app (no token typing) and opens Phone Setup.",
    )
    pair.add_argument(
        "--ttl", type=int, default=300, metavar="SECONDS",
        help="link lifetime in seconds, 30-1800 (default: %(default)s)",
    )
    pair.add_argument("--origin", default="", help="public URL the phone opens (default: gateway's own)")
    pair.add_argument("--no-qr", action="store_true", help="print only the link, no terminal QR")
    pair.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="print raw JSON")
    pair.set_defaults(func=_run(_pair))

    # favorites
    favs = sub.add_parser("favorites", help="list, add or remove favorite countries/providers")
    favs.set_defaults(func=_run(_favorites_list))
    fsub = favs.add_subparsers(dest="favorites_command")
    fsub.add_parser("list", help="list favorites").set_defaults(func=_run(_favorites_list))
    for action in ("add", "remove"):
        p = fsub.add_parser(action, help=f"{action} a favorite")
        p.add_argument("country")
        p.add_argument("--provider", default=None, help="provider id (omit for Auto)")
        if action == "add":
            p.add_argument("--label", default="", help="display label")
        p.set_defaults(func=_run(_favorites_change), fav_action=action)
