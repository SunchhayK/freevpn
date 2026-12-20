"""Per-user records of the macOS system tunnel: session history and favorites.

Both live as small JSON files next to ``vpn.state`` in the OpenVPN state
directory (``~/.us-proxy/openvpn`` by default):

* ``sessions.json`` -- one entry per tunnel session (country, provider, relay,
  start/end, duration, bytes, why it ended), newest last and capped at
  :data:`MAX_SESSIONS` so it can never grow without bound, and
* ``favorites.json`` -- an ordered list of ``{country, provider}`` shortcuts
  for ``vpn start --favorite N``.

Several processes touch these files at once (``vpn watch`` in the background,
the menu bar app polling ``vpn status``, a ``vpn stop`` from a terminal), so
every read-modify-write holds an advisory ``flock`` and every write goes to a
temporary file that is renamed over the original.  A reader therefore sees the
old file or the new one, never half of either.  Nothing here raises on a
damaged or missing file: history is a convenience, and it must never be the
reason a tunnel fails to start or stop.
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional

try:  # pragma: no cover - POSIX is the only platform the tunnel runs on
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

__all__ = [
    "SESSIONS_FILE_NAME",
    "FAVORITES_FILE_NAME",
    "MAX_SESSIONS",
    "MAX_FAVORITES",
    "SessionLog",
    "Favorites",
    "FavoritesStore",
    "atomic_write_json",
    "read_json",
]

SESSIONS_FILE_NAME = "sessions.json"
FAVORITES_FILE_NAME = "favorites.json"
MAX_SESSIONS = 200
MAX_FAVORITES = 50
LOCK_SUFFIX = ".lock"


def read_json(path: Path, default: Any) -> Any:
    """``path`` parsed as JSON, or ``default`` when it is missing or damaged."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return default
    try:
        return json.loads(text)
    except ValueError:
        return default


def atomic_write_json(path: Path, payload: Any) -> None:
    """Write ``payload`` to ``path`` through a temp file and ``os.replace``.

    The rename is atomic on one filesystem, so a concurrent reader sees either
    the previous document or this one.  Raises ``OSError`` on failure and
    leaves the previous file untouched.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            handle.flush()
            with contextlib.suppress(OSError):
                os.fsync(handle.fileno())
        os.replace(temp_name, str(target))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp_name)
        raise


@contextlib.contextmanager
def _locked(path: Path) -> Iterator[None]:
    """Hold an exclusive advisory lock on ``path.lock`` (best effort)."""
    if fcntl is None:
        yield
        return
    lock_path = Path(str(path) + LOCK_SUFFIX)
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(lock_path, "a+")
    except OSError:
        yield
        return
    try:
        with contextlib.suppress(OSError):
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()


def _int_or_none(value: Any) -> Optional[int]:
    try:
        return None if value is None else max(0, int(value))
    except (TypeError, ValueError):
        return None


class SessionLog:
    """Bounded JSON history of tunnel sessions.

    A session is *open* from the moment a tunnel's egress is verified until
    :meth:`close` records why it ended.  At most one session is open at a
    time: opening a new one first closes a leftover open one as ``"lost"``
    (the tunnel died, or a crash skipped the normal stop).
    """

    def __init__(
        self,
        state_dir: Path | str,
        *,
        clock: Callable[[], float] = time.time,
        max_sessions: int = MAX_SESSIONS,
    ) -> None:
        self.path = Path(state_dir).expanduser() / SESSIONS_FILE_NAME
        self._clock = clock
        self.max_sessions = max(1, int(max_sessions))

    # -- storage -----------------------------------------------------------

    def _load(self) -> List[Dict[str, Any]]:
        data = read_json(self.path, [])
        if isinstance(data, dict):
            data = data.get("sessions") or []
        if not isinstance(data, list):
            return []
        return [entry for entry in data if isinstance(entry, dict)]

    def _save(self, sessions: List[Dict[str, Any]]) -> bool:
        try:
            atomic_write_json(self.path, sessions[-self.max_sessions :])
        except OSError:
            return False
        return True

    # -- queries -----------------------------------------------------------

    def entries(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Sessions newest first, at most ``limit`` of them."""
        sessions = list(reversed(self._load()))
        if limit is not None and limit >= 0:
            sessions = sessions[: int(limit)]
        return sessions

    def current(self) -> Optional[Dict[str, Any]]:
        """The open session, or ``None``."""
        for entry in reversed(self._load()):
            if not entry.get("ended_at"):
                return entry
        return None

    # -- mutations ---------------------------------------------------------

    def open(
        self,
        *,
        country: str,
        provider: str = "",
        provider_name: str = "",
        server: str = "",
        hostname: str = "",
        server_id: str = "",
        city: str = "",
        region: str = "",
        pid: Optional[int] = None,
        started_at: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Record a new open session and return it.

        ``city``/``region`` record where the tunnel exits, when known.
        """
        try:
            now = float(started_at) if started_at is not None else float(self._clock())
        except (TypeError, ValueError):
            now = float(self._clock())
        entry: Dict[str, Any] = {
            "id": uuid.uuid4().hex[:12],
            "country": str(country or ""),
            "provider": str(provider or ""),
            "provider_name": str(provider_name or ""),
            "server": str(server or ""),
            "hostname": str(hostname or ""),
            "server_id": str(server_id or ""),
            "city": str(city or ""),
            "region": str(region or ""),
            "pid": pid,
            "started_at": now,
            "ended_at": None,
            "duration_s": None,
            "bytes_in": None,
            "bytes_out": None,
            "end_reason": None,
        }
        with _locked(self.path):
            sessions = self._load()
            for stale in sessions:
                if not stale.get("ended_at"):
                    self._finish(stale, "lost", now, None, None)
            sessions.append(entry)
            self._save(sessions)
        return entry

    def close(
        self,
        end_reason: str,
        *,
        ended_at: Optional[float] = None,
        bytes_in: Optional[int] = None,
        bytes_out: Optional[int] = None,
        session_id: Optional[str] = None,
        detail: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Close the open session (or ``session_id``); ``None`` when none is open."""
        now = float(ended_at if ended_at is not None else self._clock())
        with _locked(self.path):
            sessions = self._load()
            target: Optional[Dict[str, Any]] = None
            for entry in reversed(sessions):
                if entry.get("ended_at"):
                    continue
                if session_id and entry.get("id") != session_id:
                    continue
                target = entry
                break
            if target is None:
                return None
            self._finish(target, end_reason, now, bytes_in, bytes_out)
            if detail:
                target["detail"] = str(detail)[:300]
            self._save(sessions)
            return dict(target)

    def update_bytes(
        self, bytes_in: Optional[int], bytes_out: Optional[int]
    ) -> None:
        """Refresh the open session's last known byte counters.

        Interface counters vanish with the ``utun`` device, so a tunnel that
        dies on its own can only report what was sampled before.  Counters only
        move forward: a smaller sample (a new interface) never erases a larger
        earlier one.
        """
        bytes_in = _int_or_none(bytes_in)
        bytes_out = _int_or_none(bytes_out)
        if not bytes_in and not bytes_out:
            return
        with _locked(self.path):
            sessions = self._load()
            for entry in reversed(sessions):
                if entry.get("ended_at"):
                    continue
                entry["bytes_in"] = max(bytes_in or 0, _int_or_none(entry.get("bytes_in")) or 0)
                entry["bytes_out"] = max(bytes_out or 0, _int_or_none(entry.get("bytes_out")) or 0)
                self._save(sessions)
                return

    def clear(self) -> int:
        """Drop every recorded session; returns how many were removed (0 on failure)."""
        with _locked(self.path):
            removed = len(self._load())
            if removed and not self._save([]):
                return 0
        return removed

    def summary(self, now: Optional[float] = None) -> Dict[str, Any]:
        """Totals over the recorded history.

        ``duration_s`` counts an open session up to ``now``; byte totals use
        the last known counters, so a session that never reported any adds 0.
        """
        current_time = float(now if now is not None else self._clock())
        sessions = self._load()
        total_duration = 0.0
        bytes_in = 0
        bytes_out = 0
        open_count = 0
        reasons: Dict[str, int] = {}
        countries: Dict[str, int] = {}
        for entry in sessions:
            if entry.get("ended_at"):
                try:
                    total_duration += max(0.0, float(entry.get("duration_s") or 0.0))
                except (TypeError, ValueError):
                    pass
                reason = str(entry.get("end_reason") or "stopped")
                reasons[reason] = reasons.get(reason, 0) + 1
            else:
                open_count += 1
                started = entry.get("started_at")
                if started is not None:
                    try:
                        total_duration += max(0.0, current_time - float(started))
                    except (TypeError, ValueError):
                        pass
            bytes_in += _int_or_none(entry.get("bytes_in")) or 0
            bytes_out += _int_or_none(entry.get("bytes_out")) or 0
            country = str(entry.get("country") or "")
            if country:
                countries[country] = countries.get(country, 0) + 1
        return {
            "sessions": len(sessions),
            "open": open_count,
            "duration_s": round(total_duration, 1),
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "end_reasons": reasons,
            "countries": countries,
        }

    @staticmethod
    def _finish(
        entry: Dict[str, Any],
        end_reason: str,
        ended_at: float,
        bytes_in: Optional[int],
        bytes_out: Optional[int],
    ) -> None:
        started = entry.get("started_at")
        entry["ended_at"] = ended_at
        entry["duration_s"] = None
        if started is not None:
            try:
                entry["duration_s"] = round(max(0.0, ended_at - float(started)), 1)
            except (TypeError, ValueError):
                pass
        entry["end_reason"] = str(end_reason or "stopped")
        new_in = _int_or_none(bytes_in)
        new_out = _int_or_none(bytes_out)
        if new_in is not None:
            entry["bytes_in"] = max(new_in, _int_or_none(entry.get("bytes_in")) or 0)
        if new_out is not None:
            entry["bytes_out"] = max(new_out, _int_or_none(entry.get("bytes_out")) or 0)


class Favorites:
    """Ordered ``{country, provider}`` shortcuts, addressed 1-based in the CLI."""

    def __init__(self, state_dir: Path | str, *, clock: Callable[[], float] = time.time) -> None:
        self.path = Path(state_dir).expanduser() / FAVORITES_FILE_NAME
        self._clock = clock

    def _load(self) -> List[Dict[str, Any]]:
        data = read_json(self.path, [])
        if isinstance(data, dict):
            data = data.get("favorites") or []
        if not isinstance(data, list):
            return []
        rows: List[Dict[str, Any]] = []
        for entry in data:
            if isinstance(entry, dict) and entry.get("country"):
                rows.append(
                    {
                        "country": str(entry["country"]).upper(),
                        "provider": str(entry.get("provider") or ""),
                        "added_at": entry.get("added_at"),
                    }
                )
        return rows

    def list(self) -> List[Dict[str, Any]]:
        return self._load()

    def add(self, country: str, provider: str = "") -> Dict[str, Any]:
        """Add (or move to the end) one favorite.  Raises ``OSError`` on write failure."""
        entry = {
            "country": str(country).upper(),
            "provider": str(provider or ""),
            "added_at": self._clock(),
        }
        with _locked(self.path):
            rows = [
                row
                for row in self._load()
                if (row["country"], row["provider"]) != (entry["country"], entry["provider"])
            ]
            rows.append(entry)
            atomic_write_json(self.path, rows[-MAX_FAVORITES:])
        return entry

    def remove(self, key: str, provider: Optional[str] = None) -> List[Dict[str, Any]]:
        """Remove favorites by 1-based index or country code; returns what was removed."""
        key = str(key or "").strip()
        with _locked(self.path):
            rows = self._load()
            removed: List[Dict[str, Any]] = []
            if key.isdigit():
                position = int(key) - 1
                if 0 <= position < len(rows):
                    removed = [rows.pop(position)]
            else:
                code = key.upper()
                keep: List[Dict[str, Any]] = []
                for row in rows:
                    matches = row["country"] == code and (
                        provider is None or row["provider"] == provider
                    )
                    (removed if matches else keep).append(row)
                rows = keep
            if removed:
                atomic_write_json(self.path, rows)
        return removed

    def resolve(self, key: str) -> Optional[Dict[str, Any]]:
        """Favorite for a 1-based index or a country code (first match), else ``None``."""
        key = str(key or "").strip()
        rows = self._load()
        if key.isdigit():
            position = int(key) - 1
            return rows[position] if 0 <= position < len(rows) else None
        code = key.upper()
        for row in rows:
            if row["country"] == code:
                return row
        return None


#: Name used by the CLI and the tests; same class.
FavoritesStore = Favorites
