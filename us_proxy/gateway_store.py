"""Persistent JSON stores behind the Linux gateway's history/schedule/favorites API.

Every store keeps one small JSON document in the gateway data directory and
rewrites it atomically (temp file + ``fsync`` + ``os.replace``) under its own
lock, so a crash or a concurrent HTTP request never leaves a half-written file.
These classes hold no networking state; :class:`us_proxy.linux_gateway.LinuxVpnGateway`
feeds them byte counters and session events.

Standard library only.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .geo import format_location as _format_location

__all__ = [
    "HISTORY_MAX_SESSIONS",
    "USAGE_KEEP_DAYS",
    "FAVORITES_MAX",
    "read_json",
    "write_json_atomic",
    "HistoryStore",
    "UsageStore",
    "ScheduleStore",
    "FavoritesStore",
    "in_quiet_hours",
]

HISTORY_MAX_SESSIONS = 500
#: Daily usage buckets older than this are pruned (covers month + 30-day chart).
USAGE_KEEP_DAYS = 400
FAVORITES_MAX = 50
AUTO_ROTATE_MAX_MINUTES = 7 * 24 * 60
_HHMM = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")


def read_json(path: Path, default: Any) -> Any:
    """Return the decoded JSON at ``path`` or ``default`` when missing/corrupt."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def write_json_atomic(path: Path, data: Any, *, mode: int = 0o600) -> None:
    """Write ``data`` as JSON to ``path`` atomically with permissions ``mode``."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, str(path))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


class _JsonDocument:
    """A JSON file plus the lock that serializes every read-modify-write."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.lock = threading.RLock()


# -- usage -------------------------------------------------------------------


class UsageStore(_JsonDocument):
    """Per-day tunnel byte counters: ``{"days": {"YYYY-MM-DD": {"rx", "tx"}}}``."""

    def __init__(self, path: Path, *, clock: Callable[[], float] = time.time) -> None:
        super().__init__(path)
        self._clock = clock
        self._days: Dict[str, Dict[str, int]] = {}
        raw = read_json(self.path, {})
        days = raw.get("days") if isinstance(raw, dict) else None
        if isinstance(days, dict):
            for key, val in days.items():
                if isinstance(val, dict):
                    self._days[str(key)] = {"rx": _as_int(val.get("rx")), "tx": _as_int(val.get("tx"))}

    def _today(self) -> _dt.date:
        return _dt.datetime.fromtimestamp(self._clock()).date()

    def add(self, rx: int, tx: int) -> None:
        rx, tx = _as_int(rx), _as_int(tx)
        if not rx and not tx:
            return
        with self.lock:
            today = self._today()
            bucket = self._days.setdefault(today.isoformat(), {"rx": 0, "tx": 0})
            bucket["rx"] += rx
            bucket["tx"] += tx
            cutoff = (today - _dt.timedelta(days=USAGE_KEEP_DAYS)).isoformat()
            for key in [k for k in self._days if k < cutoff]:
                del self._days[key]
            write_json_atomic(self.path, {"days": self._days})

    def summary(self, *, days: int = 30) -> Dict[str, Any]:
        with self.lock:
            today = self._today()
            month_prefix = today.strftime("%Y-%m-")
            t = self._days.get(today.isoformat(), {"rx": 0, "tx": 0})
            month_rx = sum(v["rx"] for k, v in self._days.items() if k.startswith(month_prefix))
            month_tx = sum(v["tx"] for k, v in self._days.items() if k.startswith(month_prefix))
            by_day = []
            for offset in range(max(1, int(days)) - 1, -1, -1):
                key = (today - _dt.timedelta(days=offset)).isoformat()
                val = self._days.get(key, {"rx": 0, "tx": 0})
                by_day.append({"date": key, "rx": val["rx"], "tx": val["tx"]})
            return {
                "today": {"rx": t["rx"], "tx": t["tx"]},
                "month": {"rx": month_rx, "tx": month_tx},
                "by_day": by_day,
            }


# -- session history ---------------------------------------------------------


_SESSION_FIELDS = (
    "id",
    "country",
    "provider",
    "server",
    "city",
    "region",
    "started_at",
    "ended_at",
    "duration_s",
    "rx_bytes",
    "tx_bytes",
    "end_reason",
)


class HistoryStore(_JsonDocument):
    """Bounded VPN session log with one optional open (``active``) session.

    The active session is persisted too, so a gateway restart closes it with
    ``end_reason="restart"`` at the last time its byte counters were updated.
    """

    def __init__(
        self,
        path: Path,
        *,
        max_sessions: int = HISTORY_MAX_SESSIONS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        super().__init__(path)
        self.max_sessions = max(1, int(max_sessions))
        self._clock = clock
        raw = read_json(self.path, {})
        raw = raw if isinstance(raw, dict) else {}
        sessions = raw.get("sessions")
        self._sessions: List[Dict[str, Any]] = [
            dict(s) for s in (sessions if isinstance(sessions, list) else []) if isinstance(s, dict)
        ][-self.max_sessions:]
        active = raw.get("active")
        self._active: Optional[Dict[str, Any]] = None
        if isinstance(active, dict) and active.get("started_at"):
            # Left open by a previous process: close it where it was last seen.
            started = _as_float(active.get("started_at"), self._clock())
            ended = _as_float(active.get("updated_at"), started)
            self._active = dict(active)
            self._close(ended_at=ended, reason="restart")
            self._save()

    def _save(self) -> None:
        write_json_atomic(self.path, {"sessions": self._sessions, "active": self._active})

    @staticmethod
    def _public(session: Dict[str, Any], now: float) -> Dict[str, Any]:
        out = {k: session.get(k) for k in _SESSION_FIELDS}
        started = _as_float(session.get("started_at") or now, now)
        ended = session.get("ended_at")
        out["duration_s"] = int(max(0.0, (_as_float(ended, now) if ended else now) - started))
        out["rx_bytes"] = _as_int(session.get("rx_bytes"))
        out["tx_bytes"] = _as_int(session.get("tx_bytes"))
        out["city"] = str(session.get("city") or "")
        out["region"] = str(session.get("region") or "")
        out["location"] = _format_location(out["city"], out["region"])
        return out

    def _close(self, *, ended_at: float, reason: str) -> Optional[Dict[str, Any]]:
        active, self._active = self._active, None
        if active is None:
            return None
        active["ended_at"] = float(ended_at)
        active["end_reason"] = reason
        record = self._public(active, ended_at)
        self._sessions.append(record)
        del self._sessions[: max(0, len(self._sessions) - self.max_sessions)]
        return record

    @property
    def active(self) -> Optional[Dict[str, Any]]:
        with self.lock:
            return dict(self._active) if self._active else None

    def start(
        self,
        *,
        country: str,
        provider: str,
        server: str,
        city: str = "",
        region: str = "",
    ) -> Dict[str, Any]:
        """Open a new session, closing any still-open one as ``"switch"``.

        ``city``/``region`` record where the session exited, when known.
        """
        with self.lock:
            now = self._clock()
            if self._active is not None:
                self._close(ended_at=now, reason="switch")
            self._active = {
                "id": uuid.uuid4().hex[:12],
                "country": str(country or ""),
                "provider": str(provider or ""),
                "server": str(server or ""),
                "city": str(city or ""),
                "region": str(region or ""),
                "started_at": now,
                "updated_at": now,
                "ended_at": None,
                "end_reason": None,
                "rx_bytes": 0,
                "tx_bytes": 0,
            }
            self._save()
            return dict(self._active)

    def add_bytes(self, rx: int, tx: int, *, persist: bool = True) -> None:
        with self.lock:
            if self._active is None:
                return
            self._active["rx_bytes"] = _as_int(self._active.get("rx_bytes")) + _as_int(rx)
            self._active["tx_bytes"] = _as_int(self._active.get("tx_bytes")) + _as_int(tx)
            self._active["updated_at"] = self._clock()
            if persist:
                self._save()

    def end(self, reason: str) -> Optional[Dict[str, Any]]:
        """Close the open session (if any) and return its public record."""
        with self.lock:
            record = self._close(ended_at=self._clock(), reason=str(reason or "disconnect"))
            if record is not None:
                self._save()
            return record

    def clear(self) -> None:
        with self.lock:
            self._sessions = []
            self._save()

    def snapshot(self, *, limit: int = 50) -> Dict[str, Any]:
        """``{sessions, totals}``: newest first; the open session leads with ``ended_at=None``."""
        with self.lock:
            now = self._clock()
            items = [self._public(s, now) for s in self._sessions]
            if self._active is not None:
                items.append(self._public(self._active, now))
            totals = {
                "sessions": len(items),
                "duration_s": sum(s["duration_s"] for s in items),
                "rx_bytes": sum(s["rx_bytes"] for s in items),
                "tx_bytes": sum(s["tx_bytes"] for s in items),
            }
            items.reverse()
            limit = max(0, int(limit))
            return {"sessions": items[:limit], "totals": totals}


# -- schedule ----------------------------------------------------------------


def _default_schedule() -> Dict[str, Any]:
    return {
        "auto_rotate_minutes": 0,
        "auto_connect": {"enabled": False, "country": "US", "provider": None},
        "quiet_hours": {"enabled": False, "start": "23:00", "end": "07:00"},
        # Start the gateway VPN when a phone arrives on the Quick Tunnel.
        "auto_connect_on_client": True,
    }


def _parse_bool(value: Any, field: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.strip().lower() in ("1", "true", "yes", "on", "0", "false", "no", "off"):
        return value.strip().lower() in ("1", "true", "yes", "on")
    raise ValueError(f"{field} must be true or false")


def _parse_hhmm(value: Any, field: str) -> str:
    match = _HHMM.match(str(value or "").strip())
    if not match:
        raise ValueError(f"{field} must be HH:MM (24-hour)")
    return f"{int(match.group(1)):02d}:{match.group(2)}"


def _minutes(hhmm: str) -> int:
    hours, mins = hhmm.split(":")
    return int(hours) * 60 + int(mins)


def in_quiet_hours(quiet: Dict[str, Any], when: Optional[float] = None) -> bool:
    """True when ``when`` (local time) falls in ``quiet``; windows may wrap midnight."""
    if not quiet or not quiet.get("enabled"):
        return False
    try:
        start = _minutes(_parse_hhmm(quiet.get("start"), "start"))
        end = _minutes(_parse_hhmm(quiet.get("end"), "end"))
    except ValueError:
        return False
    if start == end:
        return False
    local = time.localtime(time.time() if when is None else when)
    now = local.tm_hour * 60 + local.tm_min
    if start < end:
        return start <= now < end
    return now >= start or now < end


class ScheduleStore(_JsonDocument):
    """Auto-rotate interval, boot auto-connect, phone auto-connect and quiet hours."""

    def __init__(
        self,
        path: Path,
        *,
        normalize_country: Callable[[Any], str],
        normalize_provider: Callable[[Any], Optional[str]],
    ) -> None:
        super().__init__(path)
        self._norm_country = normalize_country
        self._norm_provider = normalize_provider
        self._data = _default_schedule()
        raw = read_json(self.path, {})
        if isinstance(raw, dict):
            try:
                self._data = self._merge(self._data, raw)
            except (ValueError, TypeError):
                pass

    def _merge(self, base: Dict[str, Any], patch: Dict[str, Any]) -> Dict[str, Any]:
        out = json.loads(json.dumps(base))
        if "auto_rotate_minutes" in patch:
            try:
                raw_minutes = patch["auto_rotate_minutes"]
                if isinstance(raw_minutes, bool) or (
                    isinstance(raw_minutes, float) and not raw_minutes.is_integer()
                ):
                    raise TypeError
                minutes = int(raw_minutes or 0)
            except (TypeError, ValueError):
                raise ValueError("auto_rotate_minutes must be a whole number of minutes") from None
            if minutes < 0 or minutes > AUTO_ROTATE_MAX_MINUTES:
                raise ValueError(f"auto_rotate_minutes must be 0 (off) to {AUTO_ROTATE_MAX_MINUTES}")
            out["auto_rotate_minutes"] = minutes
        ac = patch.get("auto_connect")
        if ac is not None:
            if not isinstance(ac, dict):
                raise ValueError("auto_connect must be an object")
            if "enabled" in ac:
                out["auto_connect"]["enabled"] = _parse_bool(ac["enabled"], "auto_connect.enabled")
            if "country" in ac:
                out["auto_connect"]["country"] = self._norm_country(ac["country"])
            if "provider" in ac:
                out["auto_connect"]["provider"] = self._norm_provider(ac["provider"])
        if "auto_connect_on_client" in patch:
            out["auto_connect_on_client"] = _parse_bool(
                patch["auto_connect_on_client"], "auto_connect_on_client"
            )
        qh = patch.get("quiet_hours")
        if qh is not None:
            if not isinstance(qh, dict):
                raise ValueError("quiet_hours must be an object")
            if "enabled" in qh:
                out["quiet_hours"]["enabled"] = _parse_bool(qh["enabled"], "quiet_hours.enabled")
            for key in ("start", "end"):
                if key in qh:
                    out["quiet_hours"][key] = _parse_hhmm(qh[key], f"quiet_hours.{key}")
        return out

    def get(self) -> Dict[str, Any]:
        with self.lock:
            return json.loads(json.dumps(self._data))

    def update(self, patch: Dict[str, Any]) -> Dict[str, Any]:
        """Validate and apply any subset of fields; raises ``ValueError`` on bad input."""
        if not isinstance(patch, dict):
            raise ValueError("schedule update must be an object")
        with self.lock:
            self._data = self._merge(self._data, patch)
            write_json_atomic(self.path, self._data)
            return self.get()


# -- favorites ---------------------------------------------------------------


class FavoritesStore(_JsonDocument):
    """Saved ``(country, provider)`` shortcuts; ``provider=None`` means Auto."""

    def __init__(
        self,
        path: Path,
        *,
        normalize_country: Callable[[Any], str],
        normalize_provider: Callable[[Any], Optional[str]],
        default_label: Callable[[str, Optional[str]], str],
    ) -> None:
        super().__init__(path)
        self._norm_country = normalize_country
        self._norm_provider = normalize_provider
        self._default_label = default_label
        raw = read_json(self.path, {})
        items = raw.get("favorites") if isinstance(raw, dict) else None
        self._items: List[Dict[str, Any]] = []
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict) and item.get("country"):
                self._items.append(
                    {
                        "country": str(item["country"]).upper(),
                        "provider": item.get("provider") or None,
                        "label": str(item.get("label") or ""),
                    }
                )

    def _key(self, country: Any, provider: Any) -> Tuple[str, Optional[str]]:
        return (self._norm_country(country), self._norm_provider(provider))

    def list(self) -> List[Dict[str, Any]]:
        with self.lock:
            return [dict(item) for item in self._items]

    def add(self, *, country: Any, provider: Any = None, label: Any = None) -> List[Dict[str, Any]]:
        if not str(country or "").strip():
            raise ValueError("country is required")
        code, prov = self._key(country, provider)
        text = " ".join(str(label or "").split())[:48] or self._default_label(code, prov)
        with self.lock:
            for item in self._items:
                if (item["country"], item["provider"]) == (code, prov):
                    item["label"] = text
                    break
            else:
                if len(self._items) >= FAVORITES_MAX:
                    raise ValueError(f"At most {FAVORITES_MAX} favorites are allowed")
                self._items.append({"country": code, "provider": prov, "label": text})
            write_json_atomic(self.path, {"favorites": self._items})
            return self.list()

    def remove(self, *, country: Any, provider: Any = None) -> List[Dict[str, Any]]:
        if not str(country or "").strip():
            raise ValueError("country is required")
        key = self._key(country, provider)
        with self.lock:
            self._items = [i for i in self._items if (i["country"], i["provider"]) != key]
            write_json_atomic(self.path, {"favorites": self._items})
            return self.list()
