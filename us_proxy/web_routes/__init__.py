"""HTTP API extension routes for the gateway web app.

Every module in this package may define any of:

* ``GET_ROUTES``: ``{"/api/...": handler(request, gateway, query) -> dict | None}``
* ``POST_ROUTES``: ``{"/api/...": handler(request, gateway, body) -> dict | None}``

``request`` is the live :class:`us_proxy.web_app.GatewayRequestHandler`,
``query`` is the ``urllib.parse.parse_qs`` dict and ``body`` the parsed JSON
object. A handler that returns a dict has it sent as JSON with ``200 OK``; one
that writes its own response (``request._send_bytes(...)``) returns ``None``.
Raised exceptions become ``400`` JSON errors, like the built-in routes.

Every extension route sits behind the same bearer-token check as the
built-in ``/api/*`` routes. Paths must start with ``/api/`` and must not
collide with a built-in route or another module's route.
"""

from __future__ import annotations

import importlib
import pkgutil
from typing import Any, Callable, Dict, Tuple

__all__ = ["load_routes"]

Handler = Callable[..., Any]
_CACHE: Tuple[Dict[str, Handler], Dict[str, Handler]] | None = None


def load_routes(*, refresh: bool = False) -> Tuple[Dict[str, Handler], Dict[str, Handler]]:
    """Return ``(get_routes, post_routes)`` merged from every module here."""
    global _CACHE
    if _CACHE is not None and not refresh:
        return _CACHE
    get_routes: Dict[str, Handler] = {}
    post_routes: Dict[str, Handler] = {}
    for info in sorted(pkgutil.iter_modules(__path__), key=lambda i: i.name):
        if info.name.startswith("_"):
            continue
        module = importlib.import_module(f"{__name__}.{info.name}")
        for attr, table in (("GET_ROUTES", get_routes), ("POST_ROUTES", post_routes)):
            for path, handler in (getattr(module, attr, None) or {}).items():
                if not path.startswith("/api/"):
                    raise ValueError(f"{info.name}: route {path!r} must start with /api/")
                if path in table:
                    raise ValueError(f"{info.name}: duplicate route {path!r}")
                table[path] = handler
    _CACHE = (get_routes, post_routes)
    return _CACHE
