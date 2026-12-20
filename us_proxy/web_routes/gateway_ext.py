"""Gateway management API: devices, history, usage, schedule, favorites, phone pairing, relay.

Thin HTTP adapters over :class:`us_proxy.linux_gateway.LinuxVpnGateway`. Every
JSON response carries ``"ok"``. Unknown device ids answer ``404``; bad input
raises ``ValueError``, which the web app turns into a ``400`` JSON error.
"""

from __future__ import annotations

import urllib.parse
from http import HTTPStatus
from typing import Any, Callable, Dict, Optional

from .. import qr

from ..linux_gateway import UnknownDeviceError

__all__ = ["GET_ROUTES", "POST_ROUTES"]

_TRUTHY = ("1", "true", "yes", "on")


def _q(query: Dict[str, Any], name: str, default: str = "") -> str:
    return str((query.get(name) or [default])[0] or default)


def _int_q(query: Dict[str, Any], name: str, default: int) -> int:
    raw = _q(query, name, str(default)).strip()
    try:
        return int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer") from None


def _not_found(request: Any, fn: Callable[[], Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    # Only an unknown device id is a 404; any other KeyError is a real bug
    # and must surface as an error, not masquerade as "not found".
    try:
        return fn()
    except UnknownDeviceError as exc:
        request._send_json({"ok": False, "error": str(exc.args[0] if exc.args else exc)}, HTTPStatus.NOT_FOUND)
        return None


# -- devices -----------------------------------------------------------------


def _devices(request: Any, gw: Any, query: Dict[str, Any]) -> Dict[str, Any]:
    return gw.list_devices()


def _device_config(request: Any, gw: Any, query: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    device_id = _q(query, "id", "default")
    payload = _not_found(
        request, lambda: gw.render_device_config(device_id, endpoint_host=_q(query, "endpoint") or None)
    )
    if payload is None:
        return None
    if _q(query, "download", "0").lower() in _TRUTHY:
        request._send_bytes(
            payload["config"].encode("utf-8"),
            "text/plain; charset=utf-8",
            extra_headers={"Content-Disposition": f'attachment; filename="{payload["filename"]}"'},
        )
        return None
    return payload


def _str_field(body: Dict[str, Any], name: str) -> Any:
    """``body[name]`` when it is a string or absent; a list or object is a 400, not ``str(...)``."""
    value = body.get(name)
    if value is not None and not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    return value


def _device_add(request: Any, gw: Any, body: Dict[str, Any]) -> Dict[str, Any]:
    return gw.add_device(_str_field(body, "name"), endpoint_host=_str_field(body, "endpoint") or None)


def _device_remove(request: Any, gw: Any, body: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    return _not_found(request, lambda: gw.remove_device(body.get("id")))


def _device_rename(request: Any, gw: Any, body: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    name = _str_field(body, "name")
    return _not_found(request, lambda: gw.rename_device(body.get("id"), name))


# -- history / usage ---------------------------------------------------------


def _history(request: Any, gw: Any, query: Dict[str, Any]) -> Dict[str, Any]:
    return gw.history(limit=_int_q(query, "limit", 50))


def _history_clear(request: Any, gw: Any, body: Dict[str, Any]) -> Dict[str, Any]:
    return gw.clear_history()


def _usage(request: Any, gw: Any, query: Dict[str, Any]) -> Dict[str, Any]:
    return gw.usage(days=_int_q(query, "days", 30))


# -- schedule / favorites ----------------------------------------------------


def _schedule(request: Any, gw: Any, query: Dict[str, Any]) -> Dict[str, Any]:
    return gw.get_schedule()


def _schedule_update(request: Any, gw: Any, body: Dict[str, Any]) -> Dict[str, Any]:
    return gw.update_schedule(body)


def _favorites(request: Any, gw: Any, query: Dict[str, Any]) -> Dict[str, Any]:
    return gw.list_favorites()


def _favorites_update(request: Any, gw: Any, body: Dict[str, Any]) -> Dict[str, Any]:
    return gw.update_favorites(body)


# -- phone pairing / one-tap setup -------------------------------------------


def _origin(request: Any, body: Dict[str, Any]) -> str:
    """Body ``origin`` override, then FREEVPN_PUBLIC_URL, then the request host."""
    return request._tunnel_origin({"origin": [str(body.get("origin") or "")]})


def _pair(request: Any, gw: Any, body: Dict[str, Any]) -> Dict[str, Any]:
    minted = gw.create_pairing_code(body.get("ttl"))
    origin = _origin(request, body) or "http://127.0.0.1:8787"
    pair_url = f"{origin}/setup?{urllib.parse.urlencode({'pair': minted['code']})}"
    try:
        qr_svg = qr.render_svg(qr.encode(pair_url, level="M"), quiet=4)
    except qr.QrError:
        qr_svg = ""
    return {"ok": True, **minted, "pair_url": pair_url, "qr_svg": qr_svg}


def _phone_prepare(request: Any, gw: Any, body: Dict[str, Any]) -> Dict[str, Any]:
    connect = body.get("connect")
    payload = gw.prepare_phone(
        _origin(request, body),
        connect=None if connect is None else bool(connect),
        country=body.get("country") or None,
    )
    payload["status"] = request._attach_client_status(payload["status"])
    return payload


# -- Apple Network Relay (no-app iPhone / Mac) --------------------------------


def _relay_config(request: Any, gw: Any, query: Dict[str, Any]) -> Dict[str, Any]:
    return gw.relay_config(request._tunnel_origin(query))


GET_ROUTES = {
    "/api/devices": _devices,
    "/api/devices/config": _device_config,
    "/api/history": _history,
    "/api/usage": _usage,
    "/api/schedule": _schedule,
    "/api/favorites": _favorites,
    "/api/relay/config": _relay_config,
}

POST_ROUTES = {
    "/api/devices": _device_add,
    "/api/devices/remove": _device_remove,
    "/api/devices/rename": _device_rename,
    "/api/history/clear": _history_clear,
    "/api/schedule": _schedule_update,
    "/api/favorites": _favorites_update,
    "/api/pair": _pair,
    "/api/phone/prepare": _phone_prepare,
}
