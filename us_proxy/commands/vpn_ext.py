"""``vpn-history``, ``vpn-favorites`` and ``vpn-watch``: the macOS tunnel's extras.

* ``vpn-history`` lists (or clears) the session history that
  :class:`us_proxy.session_log.SessionLog` keeps next to ``vpn.state``, with
  totals for sessions, connected time and bytes.
* ``vpn-favorites`` manages the ordered ``{country, provider}`` shortcuts in
  :class:`us_proxy.session_log.FavoritesStore`.
* ``vpn-watch`` is a health watchdog for the local OpenVPN tunnel: it polls
  :meth:`VpnBackend.status`, logs every transition and, when the tunnel drops
  without a user's ``vpn stop``, rotates to the next server to reconnect.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from .. import geo, session_log, vpn_backend, vpn_providers

__all__ = ["register", "watch_once", "Watchdog"]

DEFAULT_HISTORY_LIMIT = 20
DEFAULT_WATCH_INTERVAL = 15.0
DEFAULT_MAX_FAILURES = 5

#: Seams for tests: the backend class and the sleep between watch passes.
_backend_factory: Callable[..., Any] = vpn_backend.VpnBackend
_sleep: Callable[[float], None] = time.sleep

#: ``stop_reason`` values written by a deliberate stop.  A tunnel that went
#: down with one of these is left alone; anything else is a drop.
USER_STOP_REASONS = frozenset({"stopped", "switched", "user", "quit"})


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _state_dir(args: argparse.Namespace) -> Path:
    raw = getattr(args, "state_dir", None)
    return Path(raw).expanduser() if raw else vpn_backend.DEFAULT_STATE_DIR


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, sort_keys=True))
    sys.stdout.flush()


def _error(message: str, json_mode: bool = False) -> int:
    if json_mode:
        _print_json({"ok": False, "error": message})
    else:
        print(f"Error: {message}", file=sys.stderr)
    return 1


def format_bytes(value: Optional[int]) -> str:
    amount = float(value or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if amount < 1024 or unit == "GB":
            return f"{amount:.0f} {unit}" if unit == "B" else f"{amount:.1f} {unit}"
        amount /= 1024
    return f"{amount:.1f} TB"  # pragma: no cover - loop always returns


def format_duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return "-"
    total = int(max(0.0, float(seconds)))
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h{minutes:02d}m"
    if minutes:
        return f"{minutes}m{secs:02d}s"
    return f"{secs}s"


def _format_time(stamp: Any) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(float(stamp)))
    except (TypeError, ValueError, OverflowError, OSError):
        return "-"


def _normalize_provider(raw: Optional[str]) -> str:
    """``""`` for Auto, else a registered provider id (raises ValueError)."""
    value = (raw or "").strip().lower()
    if value in ("", "auto", "all"):
        return ""
    try:
        vpn_providers.get_provider(value)
    except vpn_providers.VpnProviderError as exc:
        raise ValueError(str(exc)) from exc
    return value


# ---------------------------------------------------------------------------
# vpn-history
# ---------------------------------------------------------------------------


def _cmd_history(args: argparse.Namespace) -> int:
    log = session_log.SessionLog(_state_dir(args))
    if args.clear:
        removed = log.clear()
        if args.json:
            _print_json({"ok": True, "cleared": removed})
        else:
            print(f"Cleared {removed} session(s).")
        return 0
    if args.limit is not None and args.limit < 0:
        return _error("--limit must be 0 or more", args.json)
    entries = log.entries(limit=args.limit)
    summary = log.summary()
    if args.json:
        _print_json({"ok": True, "sessions": entries, "summary": summary})
        return 0
    if not entries:
        print("No VPN sessions recorded yet.")
        return 0
    print(
        f"{'STARTED':<17} {'COUNTRY':<7} {'LOCATION':<20} {'PROVIDER':<12} {'SERVER':<16} "
        f"{'DURATION':>9} {'RX':>9} {'TX':>9}  END"
    )
    now = time.time()
    for entry in entries:
        ended = entry.get("ended_at")
        duration = entry.get("duration_s")
        if not ended:
            started = entry.get("started_at")
            try:
                duration = max(0.0, now - float(started)) if started is not None else None
            except (TypeError, ValueError):
                duration = None
        provider = str(entry.get("provider_name") or entry.get("provider") or "-")
        place = geo.format_location(entry.get("city"), entry.get("region")) or "-"
        print(
            f"{_format_time(entry.get('started_at')):<17} "
            f"{str(entry.get('country') or '-'):<7} "
            f"{place[:20]:<20} "
            f"{provider[:12]:<12} "
            f"{str(entry.get('server') or '-')[:16]:<16} "
            f"{format_duration(duration):>9} "
            f"{format_bytes(entry.get('bytes_in')):>9} "
            f"{format_bytes(entry.get('bytes_out')):>9}  "
            f"{entry.get('end_reason') or 'active'}"
        )
    print(
        f"\n{summary['sessions']} session(s), {format_duration(summary['duration_s'])} "
        f"connected, RX {format_bytes(summary['bytes_in'])}, "
        f"TX {format_bytes(summary['bytes_out'])}"
    )
    return 0


# ---------------------------------------------------------------------------
# vpn-favorites
# ---------------------------------------------------------------------------


def _favorites(args: argparse.Namespace) -> session_log.FavoritesStore:
    return session_log.FavoritesStore(_state_dir(args))


def _cmd_favorites(args: argparse.Namespace) -> int:
    action = getattr(args, "fav_action", None) or "list"
    store = _favorites(args)
    json_mode = bool(args.json)
    provider: Optional[str] = None
    if action == "add":
        try:
            country = geo.normalize_country(args.country)
            provider = _normalize_provider(args.provider)
        except ValueError as exc:
            return _error(str(exc), json_mode)
        try:
            entry = store.add(country, provider)
        except OSError as exc:
            return _error(f"could not save favorites: {exc}", json_mode)
        rows = store.list()
        if json_mode:
            _print_json({"ok": True, "added": entry, "favorites": rows})
        else:
            print(f"Added favorite #{len(rows)}: {_describe(entry)}")
        return 0
    if action == "remove":
        provider = None
        if args.provider is not None:
            try:
                provider = _normalize_provider(args.provider)
            except ValueError as exc:
                return _error(str(exc), json_mode)
        key = str(args.key or "").strip()
        if not key.isdigit():
            try:
                key = geo.normalize_country(key)
            except ValueError as exc:
                return _error(str(exc), json_mode)
        try:
            removed = store.remove(key, provider)
        except OSError as exc:
            return _error(f"could not save favorites: {exc}", json_mode)
        if json_mode:
            _print_json(
                {"ok": bool(removed), "removed": removed, "favorites": store.list()}
            )
        elif removed:
            for entry in removed:
                print(f"Removed favorite: {_describe(entry)}")
        else:
            print(f"No favorite matches {args.key!r}.", file=sys.stderr)
        return 0 if removed else 1
    rows = store.list()
    if json_mode:
        _print_json({"ok": True, "favorites": rows})
        return 0
    if not rows:
        print("No favorites yet. Add one with 'vpn-favorites add SG --provider vpngate'.")
        return 0
    for index, entry in enumerate(rows, start=1):
        print(f"{index:>3}. {_describe(entry)}")
    return 0


def _describe(entry: Dict[str, Any]) -> str:
    provider = str(entry.get("provider") or "") or "auto"
    return f"{entry.get('country')} via {provider}"


# ---------------------------------------------------------------------------
# vpn-watch
# ---------------------------------------------------------------------------


class Watchdog:
    """One tunnel's health state across watch passes.

    ``check`` runs one pass: it reads :meth:`VpnBackend.status` (no egress
    lookup, so a pass is cheap), classifies it, and reconnects when the
    tunnel was expected up but its OpenVPN process is gone.  The returned
    event dict is what ``--json`` prints.
    """

    def __init__(
        self,
        backend_factory: Callable[..., Any],
        state_dir: Path,
        *,
        reconnect: bool = True,
        max_failures: int = DEFAULT_MAX_FAILURES,
        count: int = 8,
    ) -> None:
        self._factory = backend_factory
        self.state_dir = state_dir
        self.reconnect = reconnect
        self.max_failures = max(1, int(max_failures))
        self.count = max(1, int(count))
        self.failures = 0
        self.last_state: Optional[str] = None
        #: Whether the last pass found the kill switch recorded as loaded.  A
        #: failed reconnect keeps it loaded (the host stays blocked rather
        #: than open), which the event and the give-up message say.
        self.killswitch_armed = False

    def _backend(self, archived: Optional[Dict[str, Any]] = None) -> Any:
        kwargs: Dict[str, Any] = {"state_dir": self.state_dir}
        archived = archived or {}
        country = archived.get("target_country")
        if country:
            try:
                kwargs["country"] = geo.normalize_country(country)
            except ValueError:
                pass
        provider = str(
            archived.get("requested_provider") or archived.get("provider") or ""
        ).strip()
        if archived.get("auto_provider"):
            provider = "all"
        if provider:
            kwargs["provider"] = provider
        if archived.get("firewall") is False:
            kwargs["killswitch"] = False
        return self._factory(**kwargs)

    def check(self) -> Dict[str, Any]:
        probe = self._backend()
        archived = probe.read_state()
        event: Dict[str, Any] = {"ts": round(time.time(), 3)}
        try:
            status = probe.status(check_egress=False)
        except Exception as exc:  # a status failure is reported, never fatal
            status = {"running": False, "error": str(exc)}
        running = bool(status.get("running"))
        self.killswitch_armed = bool(archived.get("firewall"))
        expected_up = bool(archived.get("running")) and not running
        stop_reason = str(archived.get("stop_reason") or "")
        if running:
            state = "up"
        elif expected_up:
            state = "dropped"
        elif stop_reason and stop_reason not in USER_STOP_REASONS and self.failures:
            # Still down after a failed reconnect (which recorded the tunnel
            # as down): keep trying until the failure budget is spent.
            state = "dropped"
        else:
            state = "down"
            if stop_reason in USER_STOP_REASONS:
                self.failures = 0
        event.update(
            {
                "state": state,
                "previous": self.last_state,
                "changed": state != self.last_state,
                "pid": status.get("pid"),
                "server": status.get("server") or archived.get("server") or "",
                "provider": status.get("provider") or archived.get("provider") or "",
                "country": archived.get("target_country") or "",
                "bytes_in": status.get("bytes_in", 0),
                "bytes_out": status.get("bytes_out", 0),
            }
        )
        if state == "up":
            self.failures = 0
        if state == "dropped" and self.reconnect:
            event.update(self._reconnect(archived))
            state = event["state"]
            if state == "dropped":
                self.killswitch_armed = bool(probe.read_state().get("firewall"))
                event["killswitch_armed"] = self.killswitch_armed
        event["failures"] = self.failures
        self.last_state = state
        return event

    def _reconnect(self, archived: Dict[str, Any]) -> Dict[str, Any]:
        backend = self._backend(archived)
        try:
            index = int(archived.get("index") or 0) + int(
                archived.get("count") or self.count
            )
        except (TypeError, ValueError):
            index = 0
        try:
            result = backend.rotate(index_next=max(0, index), count=self.count)
        except Exception as exc:
            self.failures += 1
            return {
                "state": "dropped",
                "action": "reconnect",
                "ok": False,
                "error": str(exc),
            }
        ok = bool(result.get("running")) and not result.get("error")
        if ok:
            self.failures = 0
            return {
                "state": "up",
                "action": "reconnect",
                "ok": True,
                "server": result.get("server") or "",
                "provider": result.get("provider") or "",
                "pid": result.get("pid"),
            }
        self.failures += 1
        return {
            "state": "dropped",
            "action": "reconnect",
            "ok": False,
            "error": str(result.get("error") or "tunnel did not come up"),
        }

    @property
    def exhausted(self) -> bool:
        return self.failures >= self.max_failures


def watch_once(
    state_dir: Path,
    *,
    reconnect: bool = True,
    backend_factory: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """One watchdog pass (the ``--once`` path), returned as an event dict."""
    dog = Watchdog(backend_factory or _backend_factory, state_dir, reconnect=reconnect)
    return dog.check()


def _report_event(event: Dict[str, Any], json_mode: bool, verbose: bool) -> None:
    if json_mode:
        _print_json(event)
        return
    if not (event.get("changed") or event.get("action") or verbose):
        return
    stamp = time.strftime("%H:%M:%S", time.localtime(event.get("ts") or time.time()))
    where = " ".join(
        part
        for part in (
            str(event.get("country") or ""),
            str(event.get("provider") or ""),
            str(event.get("server") or ""),
        )
        if part
    )
    line = f"[{stamp}] tunnel {event['state']}"
    if where:
        line += f" ({where})"
    if event.get("action") == "reconnect":
        line += " - reconnected" if event.get("ok") else f" - reconnect failed: {event.get('error')}"
    print(line)
    sys.stdout.flush()


def _cmd_watch(args: argparse.Namespace) -> int:
    if args.interval <= 0:
        return _error("--interval must be greater than 0", args.json)
    if args.max_failures < 1:
        return _error("--max-failures must be at least 1", args.json)
    dog = Watchdog(
        _backend_factory,
        _state_dir(args),
        reconnect=not args.no_reconnect,
        max_failures=args.max_failures,
    )
    if args.once:
        event = dog.check()
        _report_event(event, args.json, verbose=True)
        return 0 if event["state"] in ("up", "down") else 1
    if not args.json:
        print(
            f"Watching the VPN tunnel every {args.interval:g}s "
            f"(reconnect {'off' if args.no_reconnect else 'on'}); Ctrl-C to stop."
        )
    try:
        while True:
            event = dog.check()
            _report_event(event, args.json, verbose=False)
            if dog.exhausted:
                message = (
                    f"giving up after {dog.failures} failed reconnect attempt(s)"
                )
                if dog.killswitch_armed:
                    message += (
                        "; the kill switch is still armed, so the host stays"
                        " blocked until 'us-proxy vpn stop' removes it"
                    )
                if args.json:
                    _print_json({"ok": False, "error": message, "failures": dog.failures})
                else:
                    print(f"Error: {message}", file=sys.stderr)
                return 1
            _sleep(args.interval)
    except KeyboardInterrupt:
        return 0


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------


def _add_state_dir(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--state-dir",
        default=None,
        help=f"OpenVPN state directory (default: {vpn_backend.DEFAULT_STATE_DIR})",
    )


def register(subparsers: "argparse._SubParsersAction") -> None:
    history = subparsers.add_parser(
        "vpn-history", help="show or clear the macOS VPN session history"
    )
    history.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_HISTORY_LIMIT,
        help=f"newest sessions to show (default: {DEFAULT_HISTORY_LIMIT})",
    )
    history.add_argument("--clear", action="store_true", help="delete the history")
    history.add_argument("--json", action="store_true", help="print JSON")
    _add_state_dir(history)
    history.set_defaults(func=_cmd_history)

    favorites = subparsers.add_parser(
        "vpn-favorites", help="manage country/provider VPN shortcuts"
    )
    favorites.add_argument("--json", action="store_true", help="print JSON")
    _add_state_dir(favorites)
    fav_sub = favorites.add_subparsers(dest="fav_action")
    fav_list = fav_sub.add_parser("list", help="list favorites (default)")
    fav_add = fav_sub.add_parser("add", help="add a favorite (or move it to the end)")
    fav_add.add_argument("country", help="country code or name, e.g. SG")
    fav_add.add_argument("--provider", default="", help="provider id (default: auto)")
    fav_remove = fav_sub.add_parser("remove", help="remove by 1-based number or country")
    fav_remove.add_argument("key", help="favorite number or country code")
    fav_remove.add_argument(
        "--provider", default=None, help="only the entry with this provider"
    )
    for sub in (fav_list, fav_add, fav_remove):
        # Also accepted after the action; SUPPRESS keeps a value given before
        # the action from being reset by the subparser's own default.
        sub.add_argument(
            "--json", action="store_true", default=argparse.SUPPRESS, help="print JSON"
        )
        sub.add_argument("--state-dir", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    favorites.set_defaults(func=_cmd_favorites, fav_action=None)

    watch = subparsers.add_parser(
        "vpn-watch", help="watch the macOS VPN tunnel and reconnect when it drops"
    )
    watch.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_WATCH_INTERVAL,
        help=f"seconds between checks (default: {DEFAULT_WATCH_INTERVAL:g})",
    )
    watch.add_argument(
        "--max-failures",
        type=int,
        default=DEFAULT_MAX_FAILURES,
        help=f"consecutive failed reconnects before giving up (default: {DEFAULT_MAX_FAILURES})",
    )
    watch.add_argument("--once", action="store_true", help="run a single check and exit")
    watch.add_argument(
        "--no-reconnect", action="store_true", help="only report, never reconnect"
    )
    watch.add_argument("--json", action="store_true", help="print one JSON event per check")
    _add_state_dir(watch)
    watch.set_defaults(func=_cmd_watch)
