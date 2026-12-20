"""One-time root-owned macOS helper for prompt-free OpenVPN & kill-switch control.

After a single administrator prompt (`./us-proxy vpn helper install`), a tightly
scoped Python 3.9-compatible helper at ``/usr/local/libexec/us-proxy-helper``
and a single-command ``sudoers.d`` rule allow ``connect``, ``disconnect``,
``rotate``, DNS switching, and ``pf`` kill-switch toggling with zero subsequent
password prompts.

Standard library only.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import firewall
from . import ovpn_sanitize

try:  # pragma: no cover - POSIX only
    import pwd
except ImportError:  # pragma: no cover - non-POSIX
    pwd = None  # type: ignore[assignment]

__all__ = [
    "HELPER_PATH",
    "HELPER_VERSION",
    "SUDOERS_PATH",
    "RUNTIME_DIR",
    "SUDO",
    "VISUDO",
    "PrivilegedHelperError",
    "render_helper_script",
    "render_sudoers_rule",
    "helper_status",
    "is_ready",
    "install",
    "uninstall",
    "run_start",
    "run_stop",
    "run_killswitch_install",
    "run_killswitch_remove",
    "run_dns_set",
    "supports_stop_dns",
    "unsupported_option",
    "STOP_DNS_FEATURE",
    "STOP_DNS_RESTORED",
]

HELPER_PATH = "/usr/local/libexec/us-proxy-helper"
HELPER_VERSION = "6"
SUDOERS_PATH = "/etc/sudoers.d/us-proxy"
RUNTIME_DIR = "/var/run/us-proxy"
LAUNCHD_LABEL = "com.usproxy.vpn"
SUDO = "/usr/bin/sudo"
VISUDO = "/usr/sbin/visudo"
OSASCRIPT = "/usr/bin/osascript"
#: Written into the rendered helper so the unprivileged side can tell, by
#: reading the installed file, whether ``stop`` accepts ``--dns-service``.
#: The version string is unchanged, so an older helper with the same version
#: is still used; it just restores DNS in a second call.
STOP_DNS_FEATURE = "us-proxy-helper-feature:stop-dns"
#: Line ``stop`` prints once it has put the resolvers back.
STOP_DNS_RESTORED = "dns-restored"

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


class PrivilegedHelperError(RuntimeError):
    """Raised when the privileged helper cannot be installed, removed, or run."""


def _current_user() -> str:
    if pwd is not None:
        try:
            return pwd.getpwuid(os.getuid()).pw_name
        except (KeyError, OSError):
            pass
    return os.environ.get("USER") or os.environ.get("LOGNAME") or ""


def _validate_username(username: str) -> str:
    name = (username or "").strip()
    if (
        not name
        or name in (".", "..", "root")
        or not _USERNAME_RE.fullmatch(name)
    ):
        raise PrivilegedHelperError(f"Invalid username for sudoers rule: {username!r}")
    return name


def render_sudoers_rule(username: str) -> str:
    """Return the tightly scoped ``/etc/sudoers.d/us-proxy`` rule for ``username``."""
    valid = _validate_username(username)
    return f"{valid} ALL=(root) NOPASSWD: {HELPER_PATH}\n"


def _shared_sanitizer_source() -> str:
    """Return ``ovpn_sanitize.py`` as text to embed in the standalone helper.

    The helper runs as root under ``/usr/bin/python3 -I`` with no access to
    this package, so the one sanitizer implementation is inlined verbatim.
    The module docstring is dropped; the imports it needs are kept (plain
    ``import`` statements are legal anywhere in a script).
    """
    src = Path(ovpn_sanitize.__file__).read_text(encoding="utf-8")
    tree_doc = ast.get_docstring(ast.parse(src))
    if tree_doc:
        body_start = src.index('"""', src.index('"""') + 3) + 3
        src = src[body_start:]
    assert "from __future__" not in src, "ovpn_sanitize must not use __future__ imports"
    return src.strip("\n") + "\n"


def render_helper_script() -> str:
    """Return the standalone Python 3.9+ root helper script.

    Executed under ``/usr/bin/python3 -I`` (Python 3.9.6 on macOS), so no Python
    3.10+ runtime syntax is used.
    """
    lan_nets_repr = repr(tuple(firewall.LAN_NETS))
    sanitizer_src = _shared_sanitizer_source()
    script = f'''#!/usr/bin/python3 -I
"""Root-owned privileged helper for us-proxy (version {HELPER_VERSION})."""

from __future__ import annotations

import argparse
import ipaddress
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

HELPER_VERSION = {HELPER_VERSION!r}
HELPER_FEATURES = ({STOP_DNS_FEATURE!r},)
STOP_DNS_RESTORED = {STOP_DNS_RESTORED!r}
RUNTIME_DIR = Path({RUNTIME_DIR!r})
LAUNCHD_LABEL = "com.usproxy.vpn"
#: Each legacy launchd bootout (start and stop alike) gets this long.
BOOTOUT_TIMEOUT = 1.5
#: How often ``start`` checks for OpenVPN's pid file and socket.
START_POLL_INTERVAL = 0.05

ANCHOR = {firewall.ANCHOR!r}
ANCHOR_PATH = Path({firewall.ANCHOR_PATH!r})
PF_CONF = Path({firewall.PF_CONF!r})
PF_CONF_BACKUP = Path({firewall.PF_CONF_BACKUP!r})
MARKER_NAME = {firewall.MARKER_NAME!r}
LAN_NETS = {lan_nets_repr}
MULTICAST_V4 = {firewall.MULTICAST_V4!r}
LINK_LOCAL_V6 = {firewall.LINK_LOCAL_V6!r}
MULTICAST_V6 = {firewall.MULTICAST_V6!r}

LAUNCHCTL = "/bin/launchctl"
PFCTL = "/sbin/pfctl"
NETWORKSETUP = "/usr/sbin/networksetup"
DSCACHEUTIL = "/usr/bin/dscacheutil"
KILLALL = "/usr/bin/killall"
KILL = "/bin/kill"
CHOWN = "/usr/sbin/chown"
PS = "/bin/ps"

OPENVPN_CANDIDATES = (
    "/opt/homebrew/sbin/openvpn",
    "/usr/local/sbin/openvpn",
    "/opt/homebrew/bin/openvpn",
    "/usr/local/bin/openvpn",
    "/usr/sbin/openvpn",
)

OPENVPN_ALLOWED_PREFIXES = (
    "/opt/homebrew/Cellar/openvpn/",
    "/opt/homebrew/sbin/",
    "/opt/homebrew/bin/",
    "/usr/local/Cellar/openvpn/",
    "/usr/local/sbin/",
    "/usr/local/bin/",
    "/usr/sbin/",
)

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_TUNNEL_IF_RE = re.compile(r"^utun[0-9]+$")

{sanitizer_src}
_extract_inline_block = extract_inline_block

# Every path the helper (as root) reads, writes or hands to OpenVPN inside the
# user's state dir is refused when it is a symlink the user could point
# anywhere.
_STATE_CHILDREN = (
    "profile.ovpn",
    "creds",
    "openvpn.pid",
    "openvpn.log",
    "manage.sock",
    MARKER_NAME,
)


def _fail(message: str, code: int = 1) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def _run(argv: Sequence[str], *, timeout: Optional[float] = 15.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _quote_ovpn_arg(value: Path) -> str:
    text = str(value)
    if any(ch.isspace() for ch in text) or '"' in text or "\\\\" in text:
        escaped = text.replace("\\\\", "\\\\\\\\").replace('"', '\\\\"')
        return f'"{{escaped}}"'
    return text


def _reject_symlink(path: Path) -> None:
    if os.path.islink(str(path)):
        _fail(f"Refusing symlink path: {{path}}")


def _validate_user(username: str) -> pwd.struct_passwd:
    name = (username or "").strip()
    if not name or name in (".", "..", "root") or not _USERNAME_RE.fullmatch(name):
        _fail(f"Invalid username: {{username!r}}")
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user is not None and sudo_user != name:
        _fail(f"User mismatch: --user {{name!r}} does not match SUDO_USER {{sudo_user!r}}")
    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        _fail(f"Unknown user: {{name!r}}")
    if pw.pw_uid == 0:
        _fail("Refusing root user")
    return pw


def _validate_state_dir(state_dir: str, username: str) -> Tuple[Path, pwd.struct_passwd]:
    pw = _validate_user(username)
    home_raw = Path(pw.pw_dir)
    if not home_raw.exists():
        _fail(f"Home directory does not exist: {{home_raw}}")
    home = home_raw.resolve()
    allowed_root = home / ".us-proxy"
    _reject_symlink(allowed_root)

    raw = Path(state_dir)
    _reject_symlink(raw)
    if not raw.is_absolute():
        raw = Path.cwd() / raw

    try:
        resolved = raw.resolve()
    except OSError as exc:
        _fail(f"Invalid state directory {{state_dir!r}}: {{exc}}")

    allowed_resolved = allowed_root.resolve()
    if resolved != allowed_resolved and allowed_resolved not in resolved.parents:
        _fail(f"State directory {{resolved}} must be inside {{allowed_resolved}}")

    # Reject symlinks on .us-proxy and every path component below home
    cur = raw
    while True:
        if cur == home_raw or cur == home or cur == cur.parent:
            break
        _reject_symlink(cur)
        cur = cur.parent

    for child in _STATE_CHILDREN:
        _reject_symlink(resolved / child)

    return resolved, pw


def _pick_openvpn() -> str:
    for candidate in OPENVPN_CANDIDATES:
        try:
            resolved = Path(candidate).resolve(strict=True)
        except OSError:
            continue
        if resolved.name != "openvpn":
            continue
        if not any(str(resolved).startswith(prefix) for prefix in OPENVPN_ALLOWED_PREFIXES):
            continue
        if resolved.is_file() and os.access(str(resolved), os.X_OK):
            return str(resolved)
    _fail("OpenVPN binary not found in allowed paths")
    return ""


def _ensure_runtime_dir() -> None:
    _reject_symlink(RUNTIME_DIR)
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    os.chown(str(RUNTIME_DIR), 0, 0)
    os.chmod(str(RUNTIME_DIR), 0o700)


def _write_root_file(path: Path, text: str, mode: int) -> None:
    _reject_symlink(path)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.chown(str(path), 0, 0)
    os.chmod(str(path), mode)


def _flush_dns() -> None:
    _run([DSCACHEUTIL, "-flushcache"])
    _run([KILLALL, "-HUP", "mDNSResponder"])


def _anchor_rules(tunnel_if: str, relays: Sequence[str]) -> str:
    if not _TUNNEL_IF_RE.fullmatch(tunnel_if):
        _fail(f"tunnel interface must match 'utunN': {{tunnel_if!r}}")
    valid_relays: List[str] = []
    for raw in relays:
        try:
            addr = ipaddress.IPv4Address(str(raw).strip())
        except ValueError:
            _fail(f"Invalid IPv4 relay address: {{raw!r}}")
        s = str(addr)
        if s not in valid_relays:
            valid_relays.append(s)
    if not valid_relays:
        _fail("At least one valid IPv4 --relay is required")

    lines: List[str] = [
        "pass quick on lo0 all",
        f"pass out quick on {{tunnel_if}} all",
        "pass out quick proto udp from any port 68 to any port 67",
        "pass out quick proto udp from any port 67 to any port 68",
    ]
    lines += [f"pass out quick inet from any to {{net}}" for net in LAN_NETS]
    lines += [
        f"pass out quick inet from any to {{MULTICAST_V4}}",
        f"pass out quick inet6 from any to {{LINK_LOCAL_V6}}",
        f"pass out quick inet6 from any to {{MULTICAST_V6}}",
    ]
    lines += [f"pass out quick inet from any to {{relay}}" for relay in valid_relays]
    lines += [
        "block return out quick inet from any to any",
        "block return out quick inet6 from any to any",
    ]
    return "".join(f"{{line}}\\n" for line in lines)


def _remove_firewall(state_dir: Path) -> None:
    _run([PFCTL, "-a", ANCHOR, "-F", "rules"])
    anchor_line = f'anchor "{{ANCHOR}}"'
    load_line = f'load anchor "{{ANCHOR}}" from "{{ANCHOR_PATH}}"'
    if PF_CONF.exists() and not PF_CONF.is_symlink():
        original = PF_CONF.read_text(encoding="utf-8", errors="replace")
        kept = [
            line
            for line in original.splitlines()
            if line not in (anchor_line, load_line)
        ]
        new_text = ("\\n".join(kept) + "\\n") if kept else ""
        if new_text != original:
            PF_CONF.write_text(new_text, encoding="utf-8")
    elif not PF_CONF.exists() and PF_CONF_BACKUP.exists() and not PF_CONF_BACKUP.is_symlink():
        shutil.copyfile(str(PF_CONF_BACKUP), str(PF_CONF))

    _run([PFCTL, "-f", str(PF_CONF)])
    marker = state_dir / MARKER_NAME
    if marker.exists() and not marker.is_symlink():
        _run([PFCTL, "-d"])
        try:
            marker.unlink()
        except OSError:
            pass


def _cmd_version(_args: argparse.Namespace) -> int:
    print(f"us-proxy-helper {{HELPER_VERSION}}")
    return 0


def _bootout_legacy_launchd(uid: int) -> None:
    # A bootout of a job that is not loaded returns at once; the short timeout
    # only bounds a wedged launchd, so neither a start nor a stop hangs on it.
    for target in (f"system/{{LAUNCHD_LABEL}}", f"gui/{{int(uid)}}/{{LAUNCHD_LABEL}}"):
        try:
            _run([LAUNCHCTL, "bootout", target], timeout=BOOTOUT_TIMEOUT)
        except subprocess.TimeoutExpired:
            pass


def _read_pid_file(pid_file: Path) -> Optional[int]:
    _reject_symlink(pid_file)
    try:
        text = pid_file.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    if not text:
        return None
    try:
        pid = int(text.split()[0])
    except (IndexError, ValueError):
        return None
    return pid if pid > 0 else None


def _stop_verified_pid(pid: int) -> None:
    ps_out = _run([PS, "-o", "comm=", "-p", str(int(pid))])
    comm = (ps_out.stdout or "").strip()
    if not comm:
        return
    if "openvpn" not in comm.lower():
        _fail(f"Refusing to kill non-OpenVPN pid {{pid}} ({{comm}})")
    _run([KILL, "-TERM", str(int(pid))])
    if _wait_gone(pid, 1.5):
        return
    _run([KILL, "-9", str(int(pid))])
    # Return only once the pid is gone, so the caller's own wait ends at once.
    _wait_gone(pid, 0.3)


def _wait_gone(pid: int, timeout: float, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while True:
        if _run([KILL, "-0", str(int(pid))]).returncode != 0:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(interval)


def _tail_lines(path: Path, count: int = 10) -> str:
    if os.path.islink(str(path)):
        return ""
    try:
        st = os.lstat(str(path))
    except OSError:
        return ""
    if not stat.S_ISREG(st.st_mode):
        return ""
    try:
        lines = [
            ln for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()
        ]
    except OSError:
        return ""
    return "\\n".join(lines[-count:])


def _unlink_if_regular(path: Path) -> None:
    if os.path.islink(str(path)):
        return
    try:
        path.unlink()
    except OSError:
        pass


def _cmd_start(args: argparse.Namespace) -> int:
    state_dir, pw = _validate_state_dir(args.state_dir, args.user)
    openvpn_bin = _pick_openvpn()
    profile_src = state_dir / "profile.ovpn"
    _reject_symlink(profile_src)
    try:
        src_st = os.lstat(str(profile_src))
    except OSError as exc:
        _fail(f"Could not read {{profile_src}}: {{exc}}")
    if not stat.S_ISREG(src_st.st_mode):
        _fail(f"Not a regular file: {{profile_src}}")

    raw_profile = profile_src.read_text(encoding="utf-8", errors="replace")
    sanitized = sanitize_ovpn_config(raw_profile)
    if not sanitized.strip():
        _fail("Profile is empty after sanitization")

    socket_file = state_dir / "manage.sock"
    pid_file = state_dir / "openvpn.pid"
    log_file = state_dir / "openvpn.log"
    for target in (socket_file, pid_file, log_file):
        _reject_symlink(target)

    _ensure_runtime_dir()
    runtime_profile = RUNTIME_DIR / "profile.ovpn"
    runtime_creds = RUNTIME_DIR / "creds"
    err_file = RUNTIME_DIR / "start.err"

    # The pushed-option guards are re-asserted here, first in the file (a
    # pull-filter's first match wins), so a profile edited on disk cannot
    # drop them or override them with a later ``pull-filter accept``.
    lines = harden_ovpn_lines(sanitized.splitlines())
    lines.append(f"management {{_quote_ovpn_arg(socket_file)}} unix")
    if args.auth:
        creds_src = state_dir / "creds"
        _reject_symlink(creds_src)
        try:
            creds_st = os.lstat(str(creds_src))
        except OSError as exc:
            _fail(f"Could not read {{creds_src}}: {{exc}}")
        if not stat.S_ISREG(creds_st.st_mode):
            _fail(f"Not a regular file: {{creds_src}}")
        creds_text = creds_src.read_text(encoding="utf-8", errors="replace")
        _write_root_file(runtime_creds, creds_text, 0o600)

    final_profile = "\\n".join(lines) + "\\n"
    _write_root_file(runtime_profile, final_profile, 0o600)

    _bootout_legacy_launchd(pw.pw_uid)
    existing_pid = _read_pid_file(pid_file)
    if existing_pid is not None and _run([KILL, "-0", str(existing_pid)]).returncode == 0:
        _stop_verified_pid(existing_pid)

    for stale in (pid_file, socket_file):
        _reject_symlink(stale)
        try:
            stale.unlink()
        except FileNotFoundError:
            pass

    # OpenVPN applies options in order and the last one wins, so the
    # script-security clamp has to FOLLOW --config: a ``script-security 2``
    # smuggled into the profile must not be able to override it.
    openvpn_cmd = [
        openvpn_bin,
        "--daemon",
        "us-proxy-vpn",
        "--writepid",
        str(pid_file),
        "--log-append",
        str(log_file),
        "--config",
        str(runtime_profile),
        "--script-security",
        "1",
    ]
    if args.auth:
        openvpn_cmd.extend(["--auth-user-pass", str(runtime_creds)])
    if args.auth or "AES-128-CBC" in final_profile:
        openvpn_cmd.extend(["--data-ciphers-fallback", "AES-128-CBC"])

    _reject_symlink(err_file)
    err_fd = os.open(str(err_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.chown(str(err_file), 0, 0)
        os.chmod(str(err_file), 0o600)
        err_fp = os.fdopen(err_fd, "wb")
    except BaseException:
        os.close(err_fd)
        raise
    try:
        completed = subprocess.run(
            openvpn_cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=err_fp,
            close_fds=True,
            start_new_session=True,
            check=False,
            timeout=10.0,
        )
    finally:
        err_fp.close()

    if completed.returncode != 0:
        err_text = ""
        try:
            if not os.path.islink(str(err_file)):
                err_text = err_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            err_text = ""
        _unlink_if_regular(err_file)
        if not err_text:
            err_text = _tail_lines(log_file, 10)
        _fail(err_text or f"openvpn exited with code {{completed.returncode}}")

    _unlink_if_regular(err_file)

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            pid_ready = pid_file.exists() and pid_file.stat().st_size > 0
        except OSError:
            pid_ready = False
        if pid_ready and log_file.exists() and socket_file.exists():
            break
        if pid_ready and not socket_file.exists():
            cur_pid = _read_pid_file(pid_file)
            if cur_pid is not None and _run([KILL, "-0", str(cur_pid)]).returncode != 0:
                tail = _tail_lines(log_file, 10)
                _fail(tail or f"OpenVPN process {{cur_pid}} exited before creating management socket")
        time.sleep(START_POLL_INTERVAL)

    existing: List[str] = []
    for target in (pid_file, log_file, socket_file):
        _reject_symlink(target)
        if target.exists():
            existing.append(str(target))
    if existing:
        _run([CHOWN, f"{{pw.pw_uid}}:{{pw.pw_gid}}", *existing])
    # OpenVPN binds the management socket with umask(0): owner-only, or any
    # local account could signal or query the root OpenVPN process.
    if str(socket_file) in existing:
        try:
            os.chmod(str(socket_file), 0o600)
        except OSError:
            pass

    _flush_dns()
    return 0


def _cmd_stop(args: argparse.Namespace) -> int:
    state_dir, pw = _validate_state_dir(args.state_dir, args.user)
    # Malformed resolver addresses are refused before anything is stopped.
    if getattr(args, "dns_service", None) is not None:
        _dns_servers(getattr(args, "dns_server", None) or [])
    _bootout_legacy_launchd(pw.pw_uid)

    target_pid = (
        int(args.pid)
        if (args.pid is not None and args.pid > 0)
        else _read_pid_file(state_dir / "openvpn.pid")
    )
    if target_pid is not None:
        _stop_verified_pid(target_pid)

    if args.remove_firewall:
        _remove_firewall(state_dir)

    # The resolvers go back after the rules are off (a resolver the anchor
    # still blocked would be unreachable) and before the one flush below, so
    # a disconnect needs a single helper run.  A failed restore is reported
    # but never fails the stop: the tunnel is already down by now.
    dns_service = getattr(args, "dns_service", None)
    if dns_service is not None:
        error = _set_dns(dns_service, _dns_servers(getattr(args, "dns_server", None) or []))
        if error:
            print(error, file=sys.stderr)
        else:
            print(STOP_DNS_RESTORED)

    for runtime_file in (
        RUNTIME_DIR / "profile.ovpn",
        RUNTIME_DIR / "creds",
        RUNTIME_DIR / "start.err",
    ):
        _unlink_if_regular(runtime_file)

    _flush_dns()
    return 0


def _cmd_killswitch_install(args: argparse.Namespace) -> int:
    state_dir, pw = _validate_state_dir(args.state_dir, args.user)
    rules_text = _anchor_rules(args.tunnel_if, args.relay)

    ANCHOR_PATH.parent.mkdir(parents=True, exist_ok=True)
    _write_root_file(ANCHOR_PATH, rules_text, 0o644)

    if not PF_CONF_BACKUP.exists() and PF_CONF.exists() and not PF_CONF.is_symlink():
        shutil.copyfile(str(PF_CONF), str(PF_CONF_BACKUP))

    anchor_line = f'anchor "{{ANCHOR}}"'
    load_line = f'load anchor "{{ANCHOR}}" from "{{ANCHOR_PATH}}"'
    if PF_CONF.exists() and not PF_CONF.is_symlink():
        pf_text = PF_CONF.read_text(encoding="utf-8", errors="replace")
        if anchor_line not in pf_text.splitlines():
            sep = "" if (not pf_text or pf_text.endswith("\\n")) else "\\n"
            PF_CONF.write_text(
                f"{{pf_text}}{{sep}}\\n{{anchor_line}}\\n{{load_line}}\\n",
                encoding="utf-8",
            )

    info = _run([PFCTL, "-s", "info"])
    if "Status: Enabled" not in (info.stdout or ""):
        marker = state_dir / MARKER_NAME
        _reject_symlink(marker)
        marker.touch(exist_ok=True)
        os.chown(str(marker), pw.pw_uid, pw.pw_gid)

    reload_res = _run([PFCTL, "-f", str(PF_CONF)])
    ignored = (
        "Use of -f option",
        "present in the main ruleset",
        "See /etc/pf.conf",
    )
    for line in ((reload_res.stdout or "") + "\\n" + (reload_res.stderr or "")).splitlines():
        stripped = line.strip()
        if stripped and not any(tok in stripped for tok in ignored):
            print(stripped)

    _run([PFCTL, "-e"])
    rules_out = _run([PFCTL, "-a", ANCHOR, "-s", "rules"])
    rule_lines = [line for line in (rules_out.stdout or "").splitlines() if line.strip()]
    print(len(rule_lines))
    return 0


def _cmd_killswitch_remove(args: argparse.Namespace) -> int:
    state_dir, _pw = _validate_state_dir(args.state_dir, args.user)
    _remove_firewall(state_dir)
    _flush_dns()
    return 0


def _dns_servers(raw_servers: Sequence[str]) -> List[str]:
    servers: List[str] = []
    for raw_srv in raw_servers:
        try:
            addr = ipaddress.ip_address(str(raw_srv).strip())
        except ValueError:
            _fail(f"Invalid DNS server address: {{raw_srv!r}}")
        servers.append(str(addr))
    return servers


def _set_dns(service: str, servers: Sequence[str]) -> str:
    """Point a known network service at ``servers``; '' on success, else the error."""
    listed = _run([NETWORKSETUP, "-listallnetworkservices"])
    if listed.returncode != 0:
        return (listed.stderr or listed.stdout or "networksetup failed").strip()
    services = set()
    for idx, raw in enumerate((listed.stdout or "").splitlines()):
        if idx == 0 and raw.lower().startswith("an asterisk"):
            continue
        cleaned = raw.strip()
        if not cleaned:
            continue
        if cleaned.startswith("*"):
            cleaned = cleaned[1:].strip()
        services.add(cleaned)
    if service not in services:
        return f"Unknown network service: {{service!r}}"

    res = _run([NETWORKSETUP, "-setdnsservers", service] + (list(servers) or ["Empty"]))
    if res.returncode != 0:
        return (res.stderr or res.stdout or "networksetup -setdnsservers failed").strip()
    return ""


def _cmd_dns_set(args: argparse.Namespace) -> int:
    servers = _dns_servers(args.server)
    error = _set_dns(args.service, servers)
    if error:
        _fail(error)
    _flush_dns()
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="us-proxy-helper")
    sub = parser.add_subparsers(dest="command")

    p_ver = sub.add_parser("version")
    p_ver.set_defaults(func=_cmd_version)

    p_start = sub.add_parser("start")
    p_start.add_argument("--state-dir", required=True)
    p_start.add_argument("--user", required=True)
    p_start.add_argument("--auth", action="store_true")
    p_start.set_defaults(func=_cmd_start)

    p_stop = sub.add_parser("stop")
    p_stop.add_argument("--state-dir", required=True)
    p_stop.add_argument("--user", required=True)
    p_stop.add_argument("--pid", type=int, default=None)
    p_stop.add_argument("--remove-firewall", action="store_true")
    p_stop.add_argument("--dns-service", default=None)
    p_stop.add_argument("--dns-server", action="append", default=[])
    p_stop.set_defaults(func=_cmd_stop)

    p_ks_in = sub.add_parser("killswitch-install")
    p_ks_in.add_argument("--state-dir", required=True)
    p_ks_in.add_argument("--user", required=True)
    p_ks_in.add_argument("--tunnel-if", required=True)
    p_ks_in.add_argument("--relay", action="append", default=[])
    p_ks_in.set_defaults(func=_cmd_killswitch_install)

    p_ks_rm = sub.add_parser("killswitch-remove")
    p_ks_rm.add_argument("--state-dir", required=True)
    p_ks_rm.add_argument("--user", required=True)
    p_ks_rm.set_defaults(func=_cmd_killswitch_remove)

    p_dns = sub.add_parser("dns-set")
    p_dns.add_argument("--service", required=True)
    p_dns.add_argument("--server", action="append", default=[])
    p_dns.set_defaults(func=_cmd_dns_set)

    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_usage(sys.stderr)
        return 2
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
'''
    return script


def helper_status(
    *,
    helper_path: str | Path = HELPER_PATH,
    sudoers_path: str | Path = SUDOERS_PATH,
    runner: Callable[..., Any] = subprocess.run,
) -> Dict[str, Any]:
    """Inspect whether the root helper is installed, safe, and matches ``HELPER_VERSION``."""
    hp = Path(helper_path)
    sp = Path(sudoers_path)
    base: Dict[str, Any] = {
        "ok": True,
        "installed": False,
        "up_to_date": False,
        "version": "",
        "helper_path": str(hp),
        "sudoers_path": str(sp),
        "error": None,
    }
    if sys.platform != "darwin":
        return base
    if hp.is_symlink():
        base["error"] = f"{hp} is a symlink"
        return base
    if not hp.exists():
        return base
    try:
        st = hp.stat()
    except OSError as exc:
        base["error"] = str(exc)
        return base

    base["installed"] = True
    if st.st_uid != 0:
        base["error"] = f"{hp} is not owned by root (uid={st.st_uid})"
        return base
    if (st.st_mode & 0o022) != 0:
        base["error"] = f"{hp} has unsafe group/world write permissions"
        return base

    try:
        completed = runner(
            [SUDO, "-n", str(hp), "version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        base["error"] = str(exc)
        return base

    if getattr(completed, "returncode", 1) != 0:
        detail = (
            getattr(completed, "stderr", "") or getattr(completed, "stdout", "") or ""
        ).strip()
        base["error"] = detail or "sudo -n version check failed"
        return base

    out = (getattr(completed, "stdout", "") or "").strip()
    parts = out.split()
    version = parts[1] if len(parts) >= 2 and parts[0] == "us-proxy-helper" else ""
    base["version"] = version
    base["up_to_date"] = version == HELPER_VERSION
    if not base["up_to_date"]:
        base["error"] = (
            f"helper version mismatch: expected {HELPER_VERSION}, got {version or 'unknown'}"
        )
    return base


def is_ready() -> bool:
    """True when the root helper is installed, safe, and callable without a password."""
    if sys.platform != "darwin":
        return False
    try:
        st = helper_status()
        return bool(st.get("installed") and st.get("up_to_date"))
    except Exception:
        return False


def _default_osascript_runner(
    commands: Sequence[Sequence[str]], timeout: Optional[float] = None
) -> Any:
    import shlex

    script = " && ".join(
        " ".join(shlex.quote(str(part)) for part in argv) for argv in commands
    )
    escaped = script.replace("\\", "\\\\").replace('"', '\\"')
    source = f'do shell script "{escaped}" with administrator privileges'
    return subprocess.run(
        [OSASCRIPT, "-e", source],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _write_private_file(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(str(path.parent), 0o700)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(str(path), 0o600)


def install(
    runner: Optional[Callable[[Sequence[Sequence[str]]], Any]] = None,
    username: Optional[str] = None,
    tmp_dir: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Install the root helper and sudoers rule in one administrator prompt."""
    user = _validate_username(username or _current_user())
    helper_src = render_helper_script()
    sudoers_src = render_sudoers_rule(user)

    work_dir = (
        Path(tmp_dir).expanduser()
        if tmp_dir
        else (Path.home() / ".us-proxy" / "tmp")
    )
    tmp_helper = work_dir / f"us-proxy-helper.{os.getpid()}.tmp"
    tmp_sudoers = work_dir / f"us-proxy-sudoers.{os.getpid()}.tmp"

    try:
        _write_private_file(tmp_helper, helper_src)
        _write_private_file(tmp_sudoers, sudoers_src)
    except OSError as exc:
        # A read-only or foreign-owned ~/.us-proxy/tmp: say so instead of a
        # traceback where ``vpn helper install --json`` should answer.
        for temp_path in (tmp_helper, tmp_sudoers):
            try:
                temp_path.unlink()
            except OSError:
                pass
        raise PrivilegedHelperError(
            f"Could not stage the helper in {work_dir}: {exc}"
        ) from exc

    uid: Optional[int] = None
    if pwd is not None:
        try:
            uid = pwd.getpwnam(user).pw_uid
        except KeyError:
            uid = None
    if uid is None and user == _current_user():
        uid = os.getuid()

    if uid is not None:
        bootout_script = (
            f"/bin/launchctl bootout gui/{int(uid)}/{LAUNCHD_LABEL} 2>/dev/null; "
            f"/bin/launchctl bootout system/{LAUNCHD_LABEL} 2>/dev/null; exit 0"
        )
    else:
        bootout_script = f"/bin/launchctl bootout system/{LAUNCHD_LABEL} 2>/dev/null; exit 0"

    helper_parent = str(Path(HELPER_PATH).parent)
    sudoers_parent = str(Path(SUDOERS_PATH).parent)
    commands: List[List[str]] = [
        ["/bin/mkdir", "-p", helper_parent],
        ["/usr/sbin/chown", "root:wheel", helper_parent],
        ["/bin/chmod", "0755", helper_parent],
        [VISUDO, "-cf", str(tmp_sudoers)],
        ["/usr/bin/install", "-o", "root", "-g", "wheel", "-m", "0755", str(tmp_helper), HELPER_PATH],
        ["/bin/mkdir", "-p", sudoers_parent],
        ["/usr/bin/install", "-o", "root", "-g", "wheel", "-m", "0440", str(tmp_sudoers), SUDOERS_PATH],
        ["/bin/sh", "-c", bootout_script],
    ]

    exec_runner = runner or _default_osascript_runner
    try:
        completed = exec_runner(commands)
    except OSError as exc:
        raise PrivilegedHelperError(f"Could not install helper: {exc}") from exc
    finally:
        for temp_path in (tmp_helper, tmp_sudoers):
            try:
                temp_path.unlink()
            except OSError:
                pass

    if getattr(completed, "returncode", 0) != 0:
        detail = (
            getattr(completed, "stderr", "") or getattr(completed, "stdout", "") or ""
        ).strip()
        if _prompt_cancelled(detail):
            raise PrivilegedHelperError("The administrator prompt was cancelled; nothing was installed.")
        raise PrivilegedHelperError(detail or "Administrator command failed while installing helper")

    return helper_status()


def _prompt_cancelled(detail: str) -> bool:
    """True when osascript reports the user dismissed the password dialog."""
    text = (detail or "").lower()
    return "(-128)" in text or "user canceled" in text or "user cancelled" in text


def uninstall(
    runner: Optional[Callable[[Sequence[Sequence[str]]], Any]] = None,
) -> Dict[str, Any]:
    """Remove the root helper, sudoers rule, and runtime directory in one admin prompt."""
    commands: List[List[str]] = [
        ["/bin/rm", "-f", SUDOERS_PATH, HELPER_PATH],
        ["/bin/rm", "-rf", RUNTIME_DIR],
    ]
    exec_runner = runner or _default_osascript_runner
    try:
        completed = exec_runner(commands)
    except OSError as exc:
        raise PrivilegedHelperError(f"Could not uninstall helper: {exc}") from exc

    if getattr(completed, "returncode", 0) != 0:
        detail = (
            getattr(completed, "stderr", "") or getattr(completed, "stdout", "") or ""
        ).strip()
        if _prompt_cancelled(detail):
            raise PrivilegedHelperError("The administrator prompt was cancelled; nothing was removed.")
        raise PrivilegedHelperError(detail or "Administrator command failed while uninstalling helper")

    return helper_status()


def _run_helper(
    args: Sequence[str],
    *,
    runner: Callable[..., Any] = subprocess.run,
    timeout: float = 15.0,
) -> str:
    argv = [SUDO, "-n", HELPER_PATH, *args]
    try:
        completed = runner(
            argv,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PrivilegedHelperError(f"Helper execution failed: {exc}") from exc
    if getattr(completed, "returncode", 0) != 0:
        detail = (
            getattr(completed, "stderr", "") or getattr(completed, "stdout", "") or ""
        ).strip()
        raise PrivilegedHelperError(
            detail or f"Helper command failed (exit {getattr(completed, 'returncode', 1)})"
        )
    return getattr(completed, "stdout", "") or ""


def run_start(
    state_dir: str | Path,
    username: str,
    *,
    requires_auth: bool = True,
    runner: Callable[..., Any] = subprocess.run,
    timeout: float = 20.0,
) -> str:
    cmd = ["start", "--state-dir", str(state_dir), "--user", username]
    if requires_auth:
        cmd.append("--auth")
    return _run_helper(cmd, runner=runner, timeout=timeout)


def run_stop(
    state_dir: str | Path,
    username: str,
    *,
    pid: Optional[int] = None,
    remove_firewall: bool = False,
    dns_service: Optional[str] = None,
    dns_servers: Sequence[str] = (),
    runner: Callable[..., Any] = subprocess.run,
    timeout: float = 15.0,
) -> str:
    """Stop OpenVPN through the helper; returns its stdout.

    With ``dns_service`` the same run also points that service back at
    ``dns_servers`` (``[]`` clears it to DHCP) and prints
    :data:`STOP_DNS_RESTORED` once it did.  Only a helper whose installed file
    carries :data:`STOP_DNS_FEATURE` understands the option
    (:func:`supports_stop_dns`); an older one fails it as an unrecognized
    argument before doing anything (:func:`unsupported_option`).
    """
    cmd = ["stop", "--state-dir", str(state_dir), "--user", username]
    if pid is not None and int(pid) > 0:
        cmd.extend(["--pid", str(int(pid))])
    if remove_firewall:
        cmd.append("--remove-firewall")
    if dns_service is not None:
        cmd.extend(["--dns-service", str(dns_service)])
        for server in dns_servers:
            cmd.extend(["--dns-server", str(server)])
    return _run_helper(cmd, runner=runner, timeout=timeout)


def supports_stop_dns(helper_path: str | Path = HELPER_PATH) -> bool:
    """True when the installed helper's ``stop`` can restore DNS in the same run.

    The helper file is world-readable (0755), so this is a read, not a sudo
    call.  Anything unreadable counts as an older helper.
    """
    try:
        with open(str(helper_path), "r", encoding="utf-8", errors="replace") as handle:
            return STOP_DNS_FEATURE in handle.read(256 * 1024)
    except OSError:
        return False


def unsupported_option(error: BaseException) -> bool:
    """True for argparse's refusal of an option an older helper does not know.

    argparse rejects the command line before the helper does anything, so a
    caller can safely retry without the option.
    """
    return "unrecognized arguments" in str(error)


def run_killswitch_install(
    state_dir: str | Path,
    username: str,
    tunnel_if: str,
    relays: Sequence[str],
    *,
    runner: Callable[..., Any] = subprocess.run,
    timeout: float = 15.0,
) -> str:
    cmd = [
        "killswitch-install",
        "--state-dir",
        str(state_dir),
        "--user",
        username,
        "--tunnel-if",
        str(tunnel_if),
    ]
    for relay in relays:
        cmd.extend(["--relay", str(relay)])
    return _run_helper(cmd, runner=runner, timeout=timeout)


def run_killswitch_remove(
    state_dir: str | Path,
    username: str,
    *,
    runner: Callable[..., Any] = subprocess.run,
    timeout: float = 15.0,
) -> str:
    return _run_helper(
        ["killswitch-remove", "--state-dir", str(state_dir), "--user", username],
        runner=runner,
        timeout=timeout,
    )


def run_dns_set(
    service: str,
    servers: Sequence[str],
    *,
    runner: Callable[..., Any] = subprocess.run,
    timeout: float = 15.0,
) -> bool:
    cmd = ["dns-set", "--service", str(service)]
    for srv in servers:
        cmd.extend(["--server", str(srv)])
    try:
        _run_helper(cmd, runner=runner, timeout=timeout)
        return True
    except PrivilegedHelperError:
        return False
