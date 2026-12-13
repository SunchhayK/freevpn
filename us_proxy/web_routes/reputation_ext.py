"""Provider intelligence API: relay reputation and the provider list cache.

* ``GET /api/reputation?provider=ID&limit=N``: relays with connect history,
  best score first.
* ``POST /api/reputation/forget`` with ``{"keys": [...], "provider": ID}`` or
  ``{"all": true}``: drops history and answers ``{"ok": true, "removed": N}``.
* ``GET /api/cache``: cached provider documents, circuit breakers and the
  last fetch outcome per cache file.

The data comes from the same helpers as ``us-proxy reputation`` and
``us-proxy cache``.  Bad input raises ``ValueError``, which the web app turns
into a ``400`` JSON error.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..commands import reputation_cmd

__all__ = ["GET_ROUTES", "POST_ROUTES"]

_TRUTHY = ("1", "true", "yes", "on")
MAX_LIMIT = 1000


def _q(query: Dict[str, Any], name: str, default: str = "") -> str:
    return str((query.get(name) or [default])[0] or default).strip()


def _limit(raw: Any) -> Optional[int]:
    if raw in (None, ""):
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValueError(f"limit must be an integer, not {raw!r}") from None
    if value < 0:
        raise ValueError("limit must not be negative")
    return min(value, MAX_LIMIT) or None


def _reputation(request: Any, gateway: Any, query: Dict[str, Any]) -> Dict[str, Any]:
    provider = _q(query, "provider") or None
    records = reputation_cmd.reputation_records(provider=provider, limit=_limit(_q(query, "limit")))
    return {"ok": True, "count": len(records), "records": records}


def _keys(body: Dict[str, Any]) -> List[str]:
    raw = body.get("keys")
    if raw is None and body.get("key"):
        raw = [body.get("key")]
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list) or not all(isinstance(k, str) for k in raw):
        raise ValueError("keys must be a list of relay key strings")
    return [k for k in raw if k.strip()]


def _reputation_forget(request: Any, gateway: Any, body: Dict[str, Any]) -> Dict[str, Any]:
    body = body if isinstance(body, dict) else {}
    forget_all = str(body.get("all", "")).strip().lower() in _TRUTHY or body.get("all") is True
    provider = str(body.get("provider") or "").strip() or None
    removed = reputation_cmd.reputation_forget(
        _keys(body), provider=provider, forget_all=forget_all
    )
    return {"ok": True, "removed": removed}


def _cache(request: Any, gateway: Any, query: Dict[str, Any]) -> Dict[str, Any]:
    status = reputation_cmd.cache_status()
    return {
        "ok": True,
        "entries": status["entries"],
        "circuits": status["circuits"],
        "fetch_status": status["fetch_status"],
    }


GET_ROUTES = {
    "/api/reputation": _reputation,
    "/api/cache": _cache,
}

POST_ROUTES = {
    "/api/reputation/forget": _reputation_forget,
}
