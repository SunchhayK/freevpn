"""Bounded reads of untrusted HTTP response bodies.

Every provider document this package downloads (the VPNGate CSV, mirror JSON,
provider pages, single ``.ovpn`` profiles, geolocation answers) comes from a
host the user does not control and may be intercepted on the way.  An
unbounded ``response.read()`` lets such a host stream gigabytes into memory;
:func:`read_capped` refuses a body that is declared or turns out to be larger
than the caller's ceiling.

Standard library only and free of package imports, so it can be used from any
module without creating an import cycle.
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "MAX_CSV_BYTES",
    "MAX_DOCUMENT_BYTES",
    "MAX_OVPN_BYTES",
    "MAX_GEO_BYTES",
    "ResponseTooLarge",
    "read_capped",
]

#: The VPNGate CSV carries one base64 profile per row and is 1-4 MB in practice.
MAX_CSV_BYTES = 16 * 1024 * 1024
#: JSON indexes and HTML provider pages (mirror pool, LEAP APIs, VPNBook).
MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
#: One OpenVPN profile or certificate bundle.
MAX_OVPN_BYTES = 1024 * 1024
#: One geolocation answer (a few hundred bytes per address).
MAX_GEO_BYTES = 256 * 1024


class ResponseTooLarge(ValueError):
    """The response body exceeds the caller's size cap.

    A :class:`ValueError` so the existing ``except (URLError, OSError,
    ValueError, ...)`` clauses around every fetch map it to the caller's own
    error type without a new branch.
    """


def _declared_length(response: Any) -> int:
    headers = getattr(response, "headers", None)
    if headers is None:
        return -1
    try:
        raw = headers.get("Content-Length")
    except Exception:
        return -1
    if raw is None:
        return -1
    try:
        return int(str(raw).strip())
    except ValueError:
        return -1


def read_capped(response: Any, limit: int) -> bytes:
    """Return at most ``limit`` bytes of ``response``; raise when it is larger.

    A ``Content-Length`` above the cap is refused before any body is read;
    otherwise ``limit + 1`` bytes are requested so an oversized body without a
    declared length is detected without buffering it whole.  Works with any
    object exposing ``read(size)`` and (optionally) ``headers``.
    """
    limit = int(limit)
    if limit <= 0:
        raise ValueError("read_capped limit must be positive")
    declared = _declared_length(response)
    if declared > limit:
        raise ResponseTooLarge(
            f"response declares {declared} bytes, more than the {limit}-byte limit"
        )
    data = response.read(limit + 1)
    if len(data) > limit:
        raise ResponseTooLarge(f"response exceeds the {limit}-byte limit")
    return data
