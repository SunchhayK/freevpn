"""Gateway observability API: diagnostics, leak test, metrics and version.

* ``GET /api/diagnostics``: gateway health checks, ``{"ok", "checks"}``.
* ``GET``/``POST /api/leaktest``: leak test from the gateway's own egress;
  optional ``country`` (query or JSON body) overrides the expected country.
* ``GET /api/metrics``: JSON snapshot, or Prometheus text with
  ``?format=prometheus``.
* ``GET /api/version``: package and Python version.

An unknown ``country`` raises ``ValueError``, which the web app turns into a
``400`` JSON error.
"""

from __future__ import annotations

import platform
import sys
from typing import Any, Dict, Optional

from .. import __version__, diagnostics, leaktest, metrics

__all__ = ["GET_ROUTES", "POST_ROUTES"]


def _q(query: Dict[str, Any], name: str, default: str = "") -> str:
    return str((query.get(name) or [default])[0] or default)


def _diagnostics(request: Any, gw: Any, query: Dict[str, Any]) -> Dict[str, Any]:
    return diagnostics.run_gateway_diagnostics(gw, observer=metrics.observe_check)


def _run_leaktest(gw: Any, country: Optional[str]) -> Dict[str, Any]:
    ctx = leaktest.gateway_context(gw, country=(country or "").strip() or None)
    report = leaktest.run_leaktest(ctx, observer=metrics.observe_check)
    report["context"] = {"country": ctx.country, "mode": ctx.mode}
    return report


def _leaktest_get(request: Any, gw: Any, query: Dict[str, Any]) -> Dict[str, Any]:
    return _run_leaktest(gw, _q(query, "country"))


def _leaktest_post(request: Any, gw: Any, body: Dict[str, Any]) -> Dict[str, Any]:
    country = body.get("country") if isinstance(body, dict) else None
    if country is not None and not isinstance(country, str):
        raise ValueError("country must be a string")
    return _run_leaktest(gw, country)


def _metrics(request: Any, gw: Any, query: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    fmt = _q(query, "format", "json").lower()
    if fmt not in ("json", "prometheus"):
        raise ValueError("format must be 'json' or 'prometheus'")
    metrics.SCRAPES.inc()
    gateway = metrics.gateway_metrics(gw)
    process = metrics.process_metrics()
    if fmt == "prometheus":
        body = gateway.expose() + process.expose() + metrics.REGISTRY.expose()
        request._send_bytes(body.encode("utf-8"), metrics.CONTENT_TYPE)
        return None
    return {"ok": True, "metrics": metrics.snapshot(gateway, process, metrics.REGISTRY)}


def _version(request: Any, gw: Any, query: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "ok": True,
        "service": "freevpn-gateway",
        "version": __version__,
        "python": platform.python_version(),
        "platform": sys.platform,
    }


GET_ROUTES = {
    "/api/diagnostics": _diagnostics,
    "/api/leaktest": _leaktest_get,
    "/api/metrics": _metrics,
    "/api/version": _version,
}

POST_ROUTES = {
    "/api/leaktest": _leaktest_post,
}
