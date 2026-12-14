"""``us-proxy reputation`` and ``us-proxy cache``: provider intelligence.

``reputation list`` prints the persisted per-relay connect history ranked by
score, ``reputation show KEY`` prints the full :func:`us_proxy.scoring.explain`
breakdown for one relay and ``reputation forget`` drops history.

``cache status`` lists the cached provider documents (age, ETag,
Last-Modified) together with each provider's circuit breaker and the last
fetch outcome, and ``cache clear`` deletes cached snapshots so the next list
fetch goes to the network.

The ``*_data`` helpers here are shared with
:mod:`us_proxy.web_routes.reputation_ext`, so the CLI and the HTTP API always
report the same thing.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from .. import provider_cache, scoring, vpn_providers

__all__ = [
    "register",
    "PROVIDER_CACHE_FILES",
    "reputation_records",
    "reputation_forget",
    "cache_status",
    "cache_clear",
]

#: Snapshot files each provider keeps in its cache directory.  Credentials
#: (``*_creds.json``) are deliberately absent: ``cache clear`` only drops
#: server lists, never the client certificates a running tunnel may need.
PROVIDER_CACHE_FILES: Dict[str, tuple] = {
    "vpngate": ("vpngate.csv",),
    "vpngate-mirror": ("vpngate_mirror.json",),
    "riseup": ("riseup_service.json",),
    "coopvpn": ("coopvpn_service.json", "coopvpn_gateways.json"),
    "vpnbook": ("vpnbook_page.html",),
}

_META_SUFFIX = ".meta.json"


# ---------------------------------------------------------------------------
# shared data helpers (also used by the web routes)
# ---------------------------------------------------------------------------


def _store(path: Optional[str] = None) -> scoring.ReputationStore:
    return scoring.ReputationStore(path) if path else scoring.default_store()


def _norm_provider(provider: Optional[str]) -> Optional[str]:
    text = str(provider or "").strip().lower()
    return text or None


def reputation_records(
    *,
    provider: Optional[str] = None,
    limit: Optional[int] = None,
    store: Optional[scoring.ReputationStore] = None,
) -> List[Dict[str, Any]]:
    """Relays with history, best score (then reliability) first."""
    target = store if store is not None else scoring.default_store()
    prov = _norm_provider(provider)
    rows = [r for r in target.records() if prov is None or r.get("provider") == prov]
    rows.sort(key=lambda r: (-float(r["score"]), -float(r["reliability"]), r["key"]))
    if limit is not None and int(limit) > 0:
        rows = rows[: int(limit)]
    return rows


def reputation_forget(
    keys: Optional[Sequence[str]] = None,
    *,
    provider: Optional[str] = None,
    forget_all: bool = False,
    store: Optional[scoring.ReputationStore] = None,
) -> int:
    """Forget ``keys`` and/or a whole ``provider``; ``forget_all`` clears everything.

    Refuses an empty selection so a missing argument can never wipe the store.
    """
    target = store if store is not None else scoring.default_store()
    wanted = [str(k).strip() for k in (keys or []) if str(k).strip()]
    prov = _norm_provider(provider)
    if forget_all:
        if wanted or prov:
            raise ValueError("--all cannot be combined with keys or --provider")
        return target.forget(None)
    if not wanted and prov is None:
        raise ValueError("Nothing to forget: give relay keys, --provider or --all")
    return target.forget(wanted or [], provider=prov)


def _provider_for_file(name: str) -> Optional[str]:
    for pid, files in PROVIDER_CACHE_FILES.items():
        if name in files:
            return pid
    return None


def _cache_dirs(cache_dir: Optional[str | Path] = None) -> List[Path]:
    if cache_dir:
        return [Path(cache_dir).expanduser()]
    seen: List[Path] = []
    for prov in vpn_providers.PROVIDERS.values():
        path = Path(getattr(prov, "cache_dir", vpn_providers.DEFAULT_CACHE_DIR))
        if path not in seen:
            seen.append(path)
    return seen or [vpn_providers.DEFAULT_CACHE_DIR]


def cache_status(cache_dir: Optional[str | Path] = None) -> Dict[str, Any]:
    """Cached documents, per-provider circuit breakers and last fetch outcomes."""
    entries: List[Dict[str, Any]] = []
    for directory in _cache_dirs(cache_dir):
        for row in provider_cache.ProviderCache(directory).entries():
            row = dict(row)
            row["dir"] = str(directory)
            row["provider"] = _provider_for_file(row["name"])
            entries.append(row)
    circuits = {pid: prov.health() for pid, prov in vpn_providers.PROVIDERS.items()}
    return {
        "entries": entries,
        "circuits": circuits,
        "fetch_status": provider_cache.last_fetch_status(),
    }


def cache_clear(
    provider: Optional[str] = None,
    cache_dir: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Delete cached snapshots (body + ``.meta.json``) for one or every provider."""
    prov = _norm_provider(provider)
    if prov == "all":
        prov = None
    if prov is not None:
        vpn_providers.get_provider(prov)  # raises VpnProviderError when unknown
    removed: List[str] = []
    for directory in _cache_dirs(cache_dir):
        cache = provider_cache.ProviderCache(directory)
        if prov is not None:
            names: Iterable[str] = PROVIDER_CACHE_FILES.get(prov, ())
        else:
            names = _all_snapshot_names(directory)
        for name in names:
            if cache.clear(name):
                removed.append(str(cache.path(name)))
    return {"removed": removed, "count": len(removed), "provider": prov}


def _all_snapshot_names(directory: Path) -> List[str]:
    """Every cached body (and orphan sidecar) except credentials and temp files."""
    names = set()
    known = {n for files in PROVIDER_CACHE_FILES.values() for n in files}
    try:
        files = [p.name for p in directory.iterdir() if p.is_file()]
    except OSError:
        return sorted(known)
    for fname in files:
        if fname.startswith(".") or fname.endswith("_creds.json"):
            continue
        if fname.endswith(_META_SUFFIX):
            fname = fname[: -len(_META_SUFFIX)]
        names.add(fname)
    return sorted(names | known)


# ---------------------------------------------------------------------------
# formatting
# ---------------------------------------------------------------------------


def _emit_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))


def _error(message: str, as_json: bool = False) -> int:
    if as_json:
        _emit_json({"ok": False, "error": message})
    else:
        print(f"Error: {message}", file=sys.stderr)
    return 1


def _fmt(value: Any, suffix: str = "", digits: int = 0) -> str:
    if value is None:
        return "-"
    try:
        return f"{float(value):.{digits}f}{suffix}"
    except (TypeError, ValueError):
        return str(value)


def _fmt_age(seconds: Any) -> str:
    try:
        secs = float(seconds)
    except (TypeError, ValueError):
        return "-"
    if secs < 120:
        return f"{secs:.0f}s"
    if secs < 7200:
        return f"{secs / 60:.0f}m"
    if secs < 172800:
        return f"{secs / 3600:.1f}h"
    return f"{secs / 86400:.1f}d"


# ---------------------------------------------------------------------------
# reputation commands
# ---------------------------------------------------------------------------


def _cmd_reputation_list(args: argparse.Namespace) -> int:
    store = _store(args.file)
    rows = reputation_records(provider=args.provider, limit=args.limit, store=store)
    if args.json:
        _emit_json({"ok": True, "path": str(store.path), "count": len(rows), "records": rows})
        return 0
    if not rows:
        print(f"No relay history recorded yet ({store.path}).")
        return 0
    header = f"{'KEY':<34} {'SCORE':>5} {'REL':>5} {'CONF':>5} {'RTT':>7} {'S/F/D':>9}  LAST"
    print(header)
    for r in rows:
        sfd = f"{r['successes']}/{r['failures']}/{r['drops']}"
        print(
            f"{r['key'][:34]:<34} {r['score']:>5.1f} {r['reliability']:>5.2f}"
            f" {r['confidence']:>5.2f} {_fmt(r['rtt_ms'], 'ms'):>7} {sfd:>9}"
            f"  {r.get('last_outcome') or '-'}"
        )
    return 0


def _cmd_reputation_show(args: argparse.Namespace) -> int:
    store = _store(args.file)
    key = scoring.relay_key(args.key)
    detail = store.explain(key)
    rec = store.get(key) or {}
    detail["country"] = rec.get("country")
    detail["last_error"] = rec.get("last_error")
    detail["first_seen"] = rec.get("first_seen")
    if args.json:
        _emit_json({"ok": bool(detail["has_history"]), "explain": detail})
        return 0 if detail["has_history"] else 1
    if not detail["has_history"]:
        print(f"No history for {key}; showing the provider prior only.", file=sys.stderr)
    rows = [
        ("key", detail["key"]),
        ("score", f"{detail['score']:.1f} / 100"),
        ("reliability", f"{detail['reliability']:.4f} (prior {detail['prior']:.2f}, lift {detail['lift']:+.4f})"),
        ("confidence", f"{detail['confidence']:.3f}"),
        ("rtt", f"{_fmt(detail['rtt_ms'], ' ms', 1)} ({detail['rtt_source']})"),
        ("connect time", _fmt(detail["connect_ms"], " ms", 1)),
        ("throughput", _fmt(detail["throughput_mbps"], " Mbps", 2)),
        ("outcomes", f"{detail['successes']} success, {detail['failures']} failure, {detail['drops']} drop"),
        ("last outcome", detail.get("last_outcome") or "-"),
        ("country", detail.get("country") or "-"),
        ("last error", detail.get("last_error") or "-"),
    ]
    width = max(len(label) for label, _ in rows)
    for label, value in rows:
        print(f"{label:<{width}}  {value}")
    return 0 if detail["has_history"] else 1


def _cmd_reputation_forget(args: argparse.Namespace) -> int:
    store = _store(args.file)
    try:
        removed = reputation_forget(
            args.keys, provider=args.provider, forget_all=args.all, store=store
        )
    except ValueError as exc:
        return _error(str(exc), args.json)
    if args.json:
        _emit_json({"ok": True, "removed": removed})
    else:
        print(f"Forgot {removed} relay record{'s' if removed != 1 else ''}.")
    return 0


# ---------------------------------------------------------------------------
# cache commands
# ---------------------------------------------------------------------------


def _cmd_cache_status(args: argparse.Namespace) -> int:
    status = cache_status(args.cache_dir)
    if args.json:
        _emit_json({"ok": True, **status})
        return 0
    entries = status["entries"]
    if entries:
        print(f"{'FILE':<26} {'PROVIDER':<15} {'AGE':>6} {'BYTES':>9}  VALIDATOR")
        for e in entries:
            validator = (
                f"etag {e['etag']}" if e.get("etag")
                else f"modified {e['last_modified']}" if e.get("last_modified")
                else "-"
            )
            print(
                f"{e['name'][:26]:<26} {(e.get('provider') or '-'):<15}"
                f" {_fmt_age(e['age_s']):>6} {e['bytes']:>9}  {validator}"
            )
    else:
        dirs = ", ".join(str(d) for d in _cache_dirs(args.cache_dir))
        print(f"No cached provider lists in {dirs}.")
    print()
    print(f"{'PROVIDER':<15} {'CIRCUIT':<10} {'FAILS':>5}  LAST FETCH")
    for pid, health in status["circuits"].items():
        circuit = health.get("circuit") or {}
        last = health.get("last_fetch") or {}
        last_text = last.get("source") or "-"
        if last.get("error"):
            last_text += f" ({last['error']})"
        print(
            f"{pid:<15} {circuit.get('state', '-'):<10}"
            f" {circuit.get('consecutive_failures', 0):>5}  {last_text}"
        )
    return 0


def _cmd_cache_clear(args: argparse.Namespace) -> int:
    try:
        result = cache_clear(args.provider, args.cache_dir)
    except (ValueError, vpn_providers.VpnProviderError) as exc:
        return _error(str(exc), args.json)
    if args.json:
        _emit_json({"ok": True, **result})
        return 0
    if not result["removed"]:
        print("Nothing to clear.")
    for path in result["removed"]:
        print(f"Removed {path}")
    return 0


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------


def _usage(parser: argparse.ArgumentParser):
    def run(args: argparse.Namespace) -> int:
        parser.print_help()
        return 2

    return run


def register(subparsers: "argparse._SubParsersAction") -> None:
    rep = subparsers.add_parser(
        "reputation",
        help="inspect or reset per-relay connect history",
        description=(
            "Per-relay reputation: decayed connect outcomes, RTT, throughput "
            "and connect time folded into a 0-100 score."
        ),
    )
    rep.set_defaults(func=_usage(rep))
    rsub = rep.add_subparsers(dest="reputation_command", metavar="<subcommand>")

    def _file_arg(p: argparse.ArgumentParser) -> None:
        p.add_argument("--file", default=None, help="reputation JSON file (default: $US_PROXY_REPUTATION_FILE or ~/.us-proxy/reputation.json)")
        p.add_argument("--json", action="store_true", help="output machine-readable JSON")

    lst = rsub.add_parser("list", help="relays with history, best score first")
    lst.add_argument("--provider", default=None, help="only this provider id")
    lst.add_argument("--limit", type=int, default=None, help="show at most N relays")
    _file_arg(lst)
    lst.set_defaults(func=_cmd_reputation_list)

    show = rsub.add_parser("show", help="full score breakdown for one relay")
    show.add_argument("key", help="relay key such as vpngate:1.2.3.4 or a bare IP")
    _file_arg(show)
    show.set_defaults(func=_cmd_reputation_show)

    forget = rsub.add_parser("forget", help="drop history for relays, a provider or everything")
    forget.add_argument("keys", nargs="*", help="relay keys (provider:ip) or bare IPs")
    forget.add_argument("--provider", default=None, help="forget every relay of this provider")
    forget.add_argument("--all", action="store_true", help="forget every relay")
    _file_arg(forget)
    forget.set_defaults(func=_cmd_reputation_forget)

    cache = subparsers.add_parser(
        "cache",
        help="inspect or clear cached provider server lists",
        description="Provider list cache: ages, validators and circuit breakers.",
    )
    cache.set_defaults(func=_usage(cache))
    csub = cache.add_subparsers(dest="cache_command", metavar="<subcommand>")

    status = csub.add_parser("status", help="cached files, ETags and circuit breakers")
    status.add_argument("--cache-dir", default=None, help="cache directory (default: the providers' own)")
    status.add_argument("--json", action="store_true", help="output machine-readable JSON")
    status.set_defaults(func=_cmd_cache_status)

    clear = csub.add_parser("clear", help="delete cached provider snapshots")
    clear.add_argument("--provider", default=None, help="only this provider id")
    clear.add_argument("--cache-dir", default=None, help="cache directory (default: the providers' own)")
    clear.add_argument("--json", action="store_true", help="output machine-readable JSON")
    clear.set_defaults(func=_cmd_cache_clear)
