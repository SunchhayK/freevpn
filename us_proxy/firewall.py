"""``pf`` kill-switch rule and command builders for the tunnel.

This module is pure: it performs no I/O, spawns no subprocess and writes no
files. :func:`anchor_rules` returns the anchor ruleset text and the two
``*_commands`` builders return the exact ``argv`` lists the caller will run, so
every byte can be asserted in tests and all privilege handling stays in one
place outside this module.

The policy is default-deny for everything except loopback, the tunnel itself,
DHCP, local subnets, link-local/multicast housekeeping and the relays named by
the caller. Both block rules use ``block return`` rather than ``block drop`` so
a blocked connection fails immediately instead of hanging until the connect
timeout.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
from pathlib import Path
from typing import List, Sequence

__all__ = [
    "ANCHOR",
    "ANCHOR_PATH",
    "PF_CONF",
    "PF_CONF_BACKUP",
    "PFCTL",
    "SED",
    "MARKER_NAME",
    "LAN_NETS",
    "MULTICAST_V4",
    "LINK_LOCAL_V6",
    "MULTICAST_V6",
    "anchor_rules",
    "install_commands",
    "remove_commands",
]

ANCHOR = "com.usproxy"
ANCHOR_PATH = "/etc/pf.anchors/com.usproxy"
PF_CONF = "/etc/pf.conf"
PF_CONF_BACKUP = "/etc/pf.conf.usproxy.bak"
PFCTL = "/sbin/pfctl"
SED = "/usr/bin/sed"
MARKER_NAME = "pf-was-disabled"

LAN_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
MULTICAST_V4 = "224.0.0.0/4"
LINK_LOCAL_V6 = "fe80::/10"
MULTICAST_V6 = "ff00::/8"

_TUNNEL_IF = re.compile(r"^utun[0-9]+$")
_ANCHOR_DIR = str(Path(ANCHOR_PATH).parent)


def _ipv4_relays(relays: Sequence[str]) -> List[str]:
    """Keep only entries that are IPv4 addresses, preserving their order.

    A hostname in a ``pf`` rule makes ``pfctl -f`` fail, which would silently
    leave the kill switch unloaded, so DNS names and IPv6 entries are dropped.

    The same holds for the rule grammar itself: ``all`` is only valid as a bare
    hosts clause, so a rule with a destination must be written ``from any to
    <addr>``.  ``pass out quick inet to <addr> all`` is a syntax error, and a
    single one of them makes ``pfctl -f`` reject the whole anchor, so the kill
    switch silently loads nothing.
    """
    kept: List[str] = []
    for relay in relays:
        try:
            address = ipaddress.ip_address(str(relay).strip())
        except ValueError:
            continue
        if address.version == 4:
            kept.append(str(address))
    return kept


def anchor_rules(
    tunnel_if: str, relays: Sequence[str], lan_nets: Sequence[str] = LAN_NETS
) -> str:
    """Return the full anchor ruleset text for ``tunnel_if``.

    ``ValueError`` is raised when ``tunnel_if`` is not a ``utunN`` device or
    when no relay survives validation: an anchor with no permitted path to the
    relay could only block the tunnel it is meant to protect.
    """
    if not _TUNNEL_IF.match(tunnel_if):
        raise ValueError(f"tunnel interface must match 'utunN': {tunnel_if!r}")
    allowed_relays = _ipv4_relays(relays)
    if not allowed_relays:
        raise ValueError("no usable IPv4 relay address in the supplied relay list")

    lines: List[str] = [
        # Loopback must be passed in *both* directions: macOS evaluates a
        # 127.0.0.1 connection on the inbound path as well, and an ``out``-only
        # pass leaves that copy to the ``block`` below, which silently kills
        # every localhost service while the kill switch is up.
        "pass quick on lo0 all",
        f"pass out quick on {tunnel_if} all",
        "pass out quick proto udp from any port 68 to any port 67",
        "pass out quick proto udp from any port 67 to any port 68",
    ]
    lines += [f"pass out quick inet from any to {net}" for net in lan_nets]
    lines += [
        f"pass out quick inet from any to {MULTICAST_V4}",
        f"pass out quick inet6 from any to {LINK_LOCAL_V6}",
        f"pass out quick inet6 from any to {MULTICAST_V6}",
    ]
    lines += [f"pass out quick inet from any to {relay}" for relay in allowed_relays]
    lines += [
        "block return out quick inet from any to any",
        "block return out quick inet6 from any to any",
    ]
    return "".join(f"{line}\n" for line in lines)


def install_commands(
    anchor_source: str, state_dir: str | Path, *, pfctl: str = PFCTL
) -> List[List[str]]:
    """Return the ordered command list that installs and enables the anchor.

    The caller runs these in order and is responsible for the privileges; this
    function only builds them. Every script but the final read-only count ends
    with ``exit 0`` and separates its steps with ``;`` rather than ``&&``, so a
    failing step never aborts the remaining ones.
    """
    quote = shlex.quote
    marker = quote(str(Path(state_dir) / MARKER_NAME))
    anchor_line = f'anchor "{ANCHOR}"'
    load_line = f'load anchor "{ANCHOR}" from "{ANCHOR_PATH}"'
    # The anchor lines are appended at most once and the printf format starts
    # with a newline, so the append stays harmless when the existing pf.conf
    # does not end in one; a mangled line would make `pfctl -f` fail and leave
    # the kill switch unloaded.
    append_step = (
        f"/usr/bin/grep -q {quote(anchor_line)} {quote(PF_CONF)}"
        f" || /usr/bin/printf '\\n%s\\n%s\\n' {quote(anchor_line)}"
        f" {quote(load_line)} >> {quote(PF_CONF)}"
    )

    install_script = "; ".join(
        [
            f"test -d {quote(_ANCHOR_DIR)} || /bin/mkdir -p {quote(_ANCHOR_DIR)}",
            f"/bin/cp {quote(str(anchor_source))} {quote(ANCHOR_PATH)}",
            f"test -f {quote(PF_CONF_BACKUP)}"
            f" || /bin/cp {quote(PF_CONF)} {quote(PF_CONF_BACKUP)}",
            append_step,
            f"{quote(pfctl)} -s info 2>/dev/null"
            f" | /usr/bin/grep -q {quote('Status: Enabled')}"
            f" || /usr/bin/touch {marker}",
            "exit 0",
        ]
    )

    return [
        ["/bin/sh", "-c", install_script],
        # ``pfctl -f`` prints three informational lines on every run; filtering
        # them out of stdout leaves only real diagnostics, such as a parse error
        # in the anchor, which the caller quotes back to the user.  ``exit 0``
        # keeps a failing reload from aborting the remaining steps.
        [
            "/bin/sh",
            "-c",
            f"{quote(pfctl)} -f {quote(PF_CONF)} 2>&1"
            f" | /usr/bin/grep -v -e {quote('Use of -f option')}"
            f" -e {quote('present in the main ruleset')}"
            f" -e {quote('See /etc/pf.conf')}; exit 0",
        ],
        # `pfctl -e` exits non-zero when pf is already enabled; the runner joins
        # commands with `&&`, so the failure must not escape this script.
        ["/bin/sh", "-c", f"{quote(pfctl)} -e 2>/dev/null; exit 0"],
        [
            "/bin/sh",
            "-c",
            f"{quote(pfctl)} -a {ANCHOR} -s rules 2>/dev/null | /usr/bin/wc -l",
        ],
    ]


def _sed_delete(line: str) -> str:
    """A BSD ``sed`` address that deletes exactly ``line`` and nothing else.

    Both ends are anchored and every basic-regular-expression metacharacter is
    escaped, so ``anchor "com.usproxy"`` never matches ``anchor
    "com.usproxy.old"`` or a commented-out copy.  ``/`` is escaped as well
    because it delimits the address; an unescaped one is a syntax error.
    """
    pattern = "".join(f"\\{char}" if char in '\\/.*^$[]' else char for char in line)
    return f"/^{pattern}$/d"


def remove_commands(state_dir: str | Path, *, pfctl: str = PFCTL) -> List[List[str]]:
    """Return the single teardown command that restores the host's firewall.

    This is the safety path, so it is one script whose steps are joined with
    ``;`` and which always ends in ``exit 0``: no step can prevent the rest of
    the teardown from running.

    The restore edits the ``pf.conf`` that is on disk *now* instead of copying
    the one-time backup over it: the backup is captured once, at the first
    install, so replaying it would undo every later change (a macOS update, a
    hand-written rule).  Only the two lines :func:`install_commands` appended are
    deleted, by anchored patterns that cannot match a foreign anchor.  The backup
    is the rescue path for a ``pf.conf`` that is missing altogether.
    """
    quote = shlex.quote
    marker = quote(str(Path(state_dir) / MARKER_NAME))
    anchor_line = f'anchor "{ANCHOR}"'
    load_line = f'load anchor "{ANCHOR}" from "{ANCHOR_PATH}"'
    deletes = " ".join(
        f"-e {quote(_sed_delete(line))}" for line in (anchor_line, load_line)
    )
    # One nested test rather than ``&&``: every step of this script is
    # independent, and a failing one must never abort the teardown.
    fallback = (
        f"if [ ! -f {quote(PF_CONF)} ]; then"
        f" if [ -f {quote(PF_CONF_BACKUP)} ]; then"
        f" /bin/cp {quote(PF_CONF_BACKUP)} {quote(PF_CONF)}; fi; fi"
    )

    # ``/etc/pf.anchors/com.usproxy`` is deliberately left on disk: it is inert
    # once the `load anchor` line is gone, and leaving it in place makes a
    # repeated install idempotent.  The backup is left too, so a rerun can still
    # rescue a pf.conf that went missing.
    script = "; ".join(
        [
            f"{quote(pfctl)} -a {ANCHOR} -F rules",
            f"{quote(SED)} -i '' {deletes} {quote(PF_CONF)}",
            fallback,
            f"{quote(pfctl)} -f {quote(PF_CONF)}",
            f"if [ -f {marker} ]; then {quote(pfctl)} -d; /bin/rm -f {marker}; fi",
            "exit 0",
        ]
    )
    return [["/bin/sh", "-c", script]]

