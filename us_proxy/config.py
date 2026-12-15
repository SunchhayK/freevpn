"""User configuration, named profiles and argparse integration.

Standard library only.  Settings live in a TOML file read with :mod:`tomllib`
and written with the small writer in :func:`dumps`, which covers the subset
this module produces (scalars, flat lists and nested tables)::

    country = "US"
    default_profile = "work"

    [proxy]
    port = 8080
    mode = "auto"

    [vpn]
    killswitch = true

    [profiles.work]
    country = "SG"
    mode = "tor"

The file is ``$US_PROXY_CONFIG`` when set, else
``$XDG_CONFIG_HOME/us-proxy/config.toml`` (``~/.config`` by default) or
``%APPDATA%\\us-proxy\\config.toml`` on Windows.

:func:`apply_to_namespace` fills every argument the user did not pass on the
command line, in the order CLI > ``US_PROXY_*`` environment > profile >
config file > built-in parser default.  Explicitly passed options are found by
re-parsing argv with every default swapped for a sentinel, so the logic works
for subcommands that other modules register.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import difflib
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, NoReturn, Optional, Sequence, Set, Tuple

try:  # Python 3.11+
    import tomllib
except ImportError:  # pragma: no cover - the CLI requires 3.11
    tomllib = None  # type: ignore[assignment]

from .log import FORMATS, LEVELS

__all__ = [
    "ConfigError",
    "Setting",
    "SETTINGS",
    "ENV_PROFILE",
    "ENV_CONFIG",
    "config_path",
    "load_config",
    "save_config",
    "dumps",
    "template",
    "find_setting",
    "coerce",
    "format_value",
    "normalize_key",
    "get_value",
    "set_value",
    "unset_value",
    "profile_names",
    "profile_settings",
    "config_settings",
    "env_settings",
    "validate_config",
    "Layers",
    "load_layers",
    "add_global_arguments",
    "propagate_global_arguments",
    "iter_parsers",
    "explicit_dests",
    "apply_to_namespace",
    "install_suggestions",
]

ENV_CONFIG = "US_PROXY_CONFIG"
ENV_PROFILE = "US_PROXY_PROFILE"
DEFAULT_PROFILE_KEY = "default_profile"
PROFILES_KEY = "profiles"

# Mirrors server.MODES; kept here so loading the config stays import-light.
PROXY_MODES = ("auto", "direct", "pool", "tor")

_BARE_KEY = re.compile(r"^[A-Za-z0-9_-]+$")
_TRUE = {"1", "true", "yes", "on", "y"}
_FALSE = {"0", "false", "no", "off", "n"}


class ConfigError(ValueError):
    """Raised for unreadable files, unknown keys or invalid values."""


@dataclass(frozen=True)
class Setting:
    """One configurable value.

    ``name`` is the short key used inside profiles and as an alias for
    ``config get/set``; ``key`` is the dotted path in the file.  ``dest`` is
    the argparse destination it fills, but only for commands whose path starts
    with one of ``scopes`` (an empty tuple scope means every command).
    ``invert`` maps a positive setting onto a negative flag such as
    ``killswitch`` -> ``--no-killswitch``.
    """

    name: str
    key: str
    kind: str
    env: str
    dest: str
    scopes: Tuple[Tuple[str, ...], ...] = ((),)
    invert: bool = False
    choices: Tuple[str, ...] = ()
    default: Any = None
    help: str = ""


_PROXY_SCOPES = (("start",), ("mac", "on"))

SETTINGS: Tuple[Setting, ...] = (
    Setting("country", "country", "country", "US_PROXY_COUNTRY", "country",
            default="US", help="default egress country (code or name)"),
    Setting("host", "proxy.host", "str", "US_PROXY_HOST", "host", _PROXY_SCOPES,
            default="127.0.0.1", help="local proxy listen address"),
    Setting("port", "proxy.port", "port", "US_PROXY_PORT", "port", _PROXY_SCOPES,
            default=8080, help="local proxy listen port"),
    Setting("mode", "proxy.mode", "choice", "US_PROXY_MODE", "mode", (("start",),),
            choices=PROXY_MODES, default="auto", help="upstream strategy"),
    Setting("pool_size", "proxy.pool_size", "int", "US_PROXY_POOL_SIZE", "pool_size",
            (("start",),), default=10, help="verified pool proxies to keep"),
    Setting("provider", "vpn.provider", "str", "US_PROXY_VPN_PROVIDER", "provider",
            (("vpn",),), default=None, help="OpenVPN provider id or auto"),
    Setting("killswitch", "vpn.killswitch", "bool", "US_PROXY_KILLSWITCH", "no_killswitch",
            (("vpn",),), invert=True, default=True, help="pf kill switch for vpn start"),
    Setting("servers", "vpn.servers", "int", "US_PROXY_VPN_SERVERS", "servers",
            (("vpn",),), default=8, help="servers merged for failover"),
    Setting("log_level", "log.level", "choice", "US_PROXY_LOG_LEVEL", "global_log_level",
            choices=LEVELS, default="warning", help="log level"),
    Setting("log_format", "log.format", "choice", "US_PROXY_LOG_FORMAT", "global_log_format",
            choices=FORMATS, default="text", help="log output format"),
    Setting("color", "log.color", "bool", "US_PROXY_COLOR", "global_no_color",
            invert=True, default=True, help="ANSI colour on a terminal"),
)

_BY_NAME = {s.name: s for s in SETTINGS}
_BY_KEY = {s.key: s for s in SETTINGS}


# ---------------------------------------------------------------------------
# file location, reading and writing
# ---------------------------------------------------------------------------


def config_path(
    override: Optional[str] = None, environ: Optional[Mapping[str, str]] = None
) -> Path:
    """Where the config file lives (it need not exist)."""
    env = os.environ if environ is None else environ
    if override:
        return Path(override).expanduser()
    if env.get(ENV_CONFIG):
        return Path(env[ENV_CONFIG]).expanduser()
    if os.name == "nt" and env.get("APPDATA"):
        return Path(env["APPDATA"]) / "us-proxy" / "config.toml"
    base = env.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base).expanduser() / "us-proxy" / "config.toml"


def load_config(path: Path) -> Dict[str, Any]:
    """Parse ``path``; a missing file is an empty config."""
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if tomllib is None:  # pragma: no cover
        raise ConfigError("reading the config file needs Python 3.11+ (tomllib)")
    try:
        return tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def save_config(data: Mapping[str, Any], path: Path) -> None:
    """Write ``data`` atomically, creating the parent directory."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = dumps(data)
    fd, tmp = tempfile.mkstemp(prefix=".config-", suffix=".toml", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _toml_key(key: str) -> str:
    return key if _BARE_KEY.match(key) else _toml_string(key)


def _toml_string(value: str) -> str:
    out = ['"']
    for ch in value:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value != value:
            return "nan"
        if value in (float("inf"), float("-inf")):
            return "inf" if value > 0 else "-inf"
        return repr(value)
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, (_dt.datetime, _dt.date, _dt.time)):
        # tomllib returns these for hand-written TOML dates; keep them valid.
        return value.isoformat()
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    raise TypeError(f"cannot write {type(value).__name__} to TOML")


def dumps(data: Mapping[str, Any]) -> str:
    """Serialise ``data`` as TOML: root scalars first, then ``[a.b]`` tables.

    Empty tables are kept as a bare ``[a.b]`` header so an empty profile
    survives a round trip.  Arrays of tables and inline tables are not
    supported because the config never needs them.
    """
    lines: List[str] = []

    def emit(table: Mapping[str, Any], prefix: Tuple[str, ...]) -> None:
        scalars = [(k, v) for k, v in table.items() if not isinstance(v, Mapping)]
        tables = [(k, v) for k, v in table.items() if isinstance(v, Mapping)]
        if prefix and (scalars or not table):
            if lines:
                lines.append("")
            lines.append("[" + ".".join(_toml_key(p) for p in prefix) + "]")
        for key, value in scalars:
            if isinstance(value, (list, tuple)) and any(isinstance(i, Mapping) for i in value):
                raise TypeError("arrays of tables are not supported")
            lines.append(f"{_toml_key(key)} = {_toml_value(value)}")
        for key, value in tables:
            emit(value, prefix + (key,))

    emit(data, ())
    return "\n".join(lines) + ("\n" if lines else "")


def template() -> str:
    """A commented starter file listing every setting and its default."""
    out = [
        "# us-proxy configuration (TOML).",
        "# Precedence: command-line flags > US_PROXY_* environment > profile >",
        "# this file > built-in defaults.  Uncomment a line to change it, or use",
        "# 'us-proxy config set KEY VALUE' (which rewrites this file without comments).",
        "",
        "# Profile applied when --profile is not given (see 'us-proxy profile use').",
        '# default_profile = "work"',
    ]
    section = None
    for setting in SETTINGS:
        head, _, leaf = setting.key.rpartition(".")
        if head != section:
            section = head
            out.append("")
            if head:
                out.append(f"[{head}]")
        default = "auto" if setting.default is None else setting.default
        comment = f"  # {setting.help}"
        if setting.choices:
            comment += f": {', '.join(setting.choices)}"
        out.append(f"# {leaf} = {_toml_value(default)}{comment}")
    out += [
        "",
        "# Named profiles take any setting above by its short name:",
        "# " + ", ".join(s.name for s in SETTINGS) + ".",
        "# [profiles.work]",
        '# country = "SG"',
        '# mode = "tor"',
        "",
    ]
    return "\n".join(out)


# ---------------------------------------------------------------------------
# keys and values
# ---------------------------------------------------------------------------


def find_setting(key: str) -> Optional[Setting]:
    """Look a setting up by short name (``port``) or dotted key (``proxy.port``)."""
    key = key.strip().replace("-", "_") if "." not in key else key.strip()
    return _BY_NAME.get(key) or _BY_KEY.get(key)


def _parse_bool(raw: str) -> bool:
    text = raw.strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    raise ValueError(f"expected true/false, got {raw!r}")


def coerce(setting: Setting, value: Any) -> Any:
    """Validate ``value`` for ``setting``; strings (from the CLI or env) are parsed."""
    label = setting.key
    try:
        if setting.kind == "bool":
            if isinstance(value, bool):
                return value
            if isinstance(value, str):
                return _parse_bool(value)
            raise ValueError(f"expected true/false, got {value!r}")
        if setting.kind in ("int", "port"):
            if isinstance(value, bool):
                raise ValueError(f"expected an integer, got {value!r}")
            number = int(str(value).strip()) if isinstance(value, str) else value
            if not isinstance(number, int):
                raise ValueError(f"expected an integer, got {value!r}")
            low = 0 if setting.kind == "port" else 1
            if number < low or (setting.kind == "port" and number > 65535):
                raise ValueError(f"out of range: {number}")
            return number
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"expected a non-empty string, got {value!r}")
        text = value.strip()
        if setting.kind == "country":
            from .geo import normalize_country

            return normalize_country(text)
        if setting.kind == "choice":
            lowered = text.lower()
            if lowered not in setting.choices:
                raise ValueError(
                    f"invalid choice {text!r} (choose from {', '.join(setting.choices)})"
                )
            return lowered
        return text
    except ValueError as exc:
        raise ConfigError(f"{label}: {exc}") from None


def format_value(value: Any) -> str:
    """Render a value for humans: strings bare, everything else as TOML."""
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        return dumps(value).rstrip("\n")
    return _toml_value(value)


def _valid_profile_name(name: str) -> bool:
    return bool(_BARE_KEY.match(name or ""))


def normalize_key(key: str) -> Tuple[str, Optional[Setting]]:
    """Canonical dotted key for ``config get/set/unset``.

    ``port`` -> ``proxy.port``; ``profiles.work.proxy.port`` ->
    ``profiles.work.port`` (profiles store short names).  Unknown keys are
    returned unchanged with ``None`` so ``get``/``unset`` can still reach them.
    """
    key = key.strip()
    if key == DEFAULT_PROFILE_KEY:
        return key, None
    parts = key.split(".")
    if parts[0] == PROFILES_KEY and len(parts) >= 3:
        setting = find_setting(".".join(parts[2:])) or find_setting(parts[-1])
        if setting is not None:
            return f"{PROFILES_KEY}.{parts[1]}.{setting.name}", setting
        return key, None
    setting = find_setting(key)
    if setting is not None:
        return setting.key, setting
    return key, None


def get_value(data: Mapping[str, Any], key: str) -> Any:
    """Return the value at dotted ``key`` or raise :class:`KeyError`."""
    node: Any = data
    for part in key.split("."):
        if not isinstance(node, Mapping) or part not in node:
            raise KeyError(key)
        node = node[part]
    return node


def set_value(data: Dict[str, Any], key: str, value: Any) -> None:
    node = data
    parts = key.split(".")
    for part in parts[:-1]:
        child = node.get(part)
        if not isinstance(child, dict):
            child = {}
            node[part] = child
        node = child
    node[parts[-1]] = value


def unset_value(data: Dict[str, Any], key: str) -> bool:
    """Remove dotted ``key``, pruning tables left empty.  False if absent."""
    parts = key.split(".")
    trail: List[Tuple[Dict[str, Any], str]] = []
    node: Any = data
    for part in parts[:-1]:
        if not isinstance(node, dict) or not isinstance(node.get(part), dict):
            return False
        trail.append((node, part))
        node = node[part]
    if not isinstance(node, dict) or parts[-1] not in node:
        return False
    del node[parts[-1]]
    for parent, part in reversed(trail):
        if parent[part]:
            break
        del parent[part]
    return True


def profile_names(data: Mapping[str, Any]) -> List[str]:
    profiles = data.get(PROFILES_KEY)
    if not isinstance(profiles, Mapping):
        return []
    return sorted(k for k, v in profiles.items() if isinstance(v, Mapping))


def _flatten(table: Mapping[str, Any], prefix: str = "") -> Iterator[Tuple[str, Any]]:
    for key, value in table.items():
        dotted = f"{prefix}{key}"
        if isinstance(value, Mapping):
            yield from _flatten(value, dotted + ".")
        else:
            yield dotted, value


def _collect(pairs: Iterator[Tuple[str, Any]], where: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for dotted, value in pairs:
        setting = find_setting(dotted)
        if setting is None and "." in dotted:
            # Profiles accept short names but also [profiles.x.proxy] sections.
            setting = find_setting(dotted.rsplit(".", 1)[-1])
        if setting is None:
            continue
        try:
            out[setting.name] = coerce(setting, value)
        except ConfigError as exc:
            raise ConfigError(f"{where}: {exc}") from None
    return out


def config_settings(data: Mapping[str, Any]) -> Dict[str, Any]:
    """Validated top-level settings from the file, keyed by short name."""
    pairs = (
        (k, v) for k, v in _flatten(data)
        if not k.startswith(PROFILES_KEY + ".") and k != DEFAULT_PROFILE_KEY
    )
    return _collect(pairs, "config")


def profile_settings(data: Mapping[str, Any], name: str) -> Dict[str, Any]:
    """Validated settings of profile ``name``; :class:`ConfigError` if unknown."""
    profiles = data.get(PROFILES_KEY)
    table = profiles.get(name) if isinstance(profiles, Mapping) else None
    if not isinstance(table, Mapping):
        known = ", ".join(profile_names(data)) or "none defined"
        raise ConfigError(f"unknown profile {name!r} (known: {known})")
    return _collect(_flatten(table), f"profile {name!r}")


def env_settings(environ: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Settings given as ``US_PROXY_*`` environment variables."""
    env = os.environ if environ is None else environ
    out: Dict[str, Any] = {}
    for setting in SETTINGS:
        raw = env.get(setting.env)
        if raw is None or not raw.strip():
            continue
        try:
            out[setting.name] = coerce(setting, raw)
        except ConfigError as exc:
            raise ConfigError(f"{setting.env}: {exc}") from None
    return out


def validate_config(data: Mapping[str, Any]) -> List[str]:
    """Human-readable problems in ``data`` (unknown keys, bad values)."""
    problems: List[str] = []
    for dotted, value in _flatten(data):
        if dotted == DEFAULT_PROFILE_KEY:
            if not isinstance(value, str):
                problems.append(f"{dotted}: expected a profile name")
            continue
        parts = dotted.split(".")
        if parts[0] == PROFILES_KEY:
            if len(parts) < 3:
                problems.append(f"{dotted}: profiles must be tables")
                continue
            setting = find_setting(".".join(parts[2:])) or find_setting(parts[-1])
        else:
            setting = find_setting(dotted)
        if setting is None:
            problems.append(f"{dotted}: unknown key")
            continue
        try:
            coerce(setting, value)
        except ConfigError as exc:
            problems.append(f"{dotted}: {str(exc).split(': ', 1)[-1]}")
    default = data.get(DEFAULT_PROFILE_KEY)
    if isinstance(default, str) and default not in profile_names(data):
        problems.append(f"{DEFAULT_PROFILE_KEY}: profile {default!r} is not defined")
    return problems


# ---------------------------------------------------------------------------
# layered resolution
# ---------------------------------------------------------------------------


@dataclass
class Layers:
    """Everything below the command line, highest precedence first."""

    path: Path
    data: Dict[str, Any] = field(default_factory=dict)
    env: Dict[str, Any] = field(default_factory=dict)
    profile: Dict[str, Any] = field(default_factory=dict)
    profile_name: Optional[str] = None
    profile_source: Optional[str] = None
    config: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    def lookup(self, name: str) -> Optional[Tuple[Any, str]]:
        """``(value, source)`` for setting ``name`` or ``None`` when unset."""
        if name in self.env:
            return self.env[name], f"env {_BY_NAME[name].env}"
        if name in self.profile:
            return self.profile[name], f"profile {self.profile_name}"
        if name in self.config:
            return self.config[name], "config"
        return None

    def effective(self) -> Dict[str, Tuple[Any, str]]:
        """Every setting with its winning value and source (CLI excluded)."""
        out: Dict[str, Tuple[Any, str]] = {}
        for setting in SETTINGS:
            out[setting.name] = self.lookup(setting.name) or (setting.default, "default")
        return out


def load_layers(
    path: Optional[Path] = None,
    profile: Optional[str] = None,
    environ: Optional[Mapping[str, str]] = None,
    *,
    strict: bool = True,
) -> Layers:
    """Read the config, pick a profile and collect env overrides.

    The profile comes from ``profile`` (``--profile``), then
    ``$US_PROXY_PROFILE``, then ``default_profile`` in the file.  An unknown
    explicit profile always raises; with ``strict=False`` a broken file or a
    stale ``default_profile`` only adds to :attr:`Layers.warnings`.
    """
    env = os.environ if environ is None else environ
    layers = Layers(path=Path(path) if path else config_path(environ=env))
    try:
        layers.data = load_config(layers.path)
        layers.config = config_settings(layers.data)
    except ConfigError as exc:
        if strict:
            raise
        layers.warnings.append(f"ignoring config file: {exc}")
        layers.data, layers.config = {}, {}
    layers.env = env_settings(env)

    name, source = profile, "--profile"
    if not name and env.get(ENV_PROFILE):
        name, source = env[ENV_PROFILE], f"env {ENV_PROFILE}"
    if not name:
        default = layers.data.get(DEFAULT_PROFILE_KEY)
        if isinstance(default, str) and default:
            if default in profile_names(layers.data):
                name, source = default, DEFAULT_PROFILE_KEY
            else:
                layers.warnings.append(
                    f"default_profile {default!r} is not defined; ignoring it"
                )
    if name:
        try:
            layers.profile = profile_settings(layers.data, name)
        except ConfigError as exc:
            # An explicit --profile/env choice must fail loudly; a broken
            # default_profile only degrades to a warning when not strict.
            if strict or source != DEFAULT_PROFILE_KEY:
                raise
            layers.warnings.append(f"ignoring default_profile: {exc}")
            return layers
        layers.profile_name, layers.profile_source = name, source
    return layers


# ---------------------------------------------------------------------------
# argparse integration
# ---------------------------------------------------------------------------

_GLOBAL_DESTS = (
    "global_profile",
    "global_config",
    "global_log_level",
    "global_log_format",
    "global_verbose",
    "global_quiet",
    "global_no_color",
)


def add_global_arguments(parser: argparse.ArgumentParser, *, suppress: bool = False) -> None:
    """Add ``--profile/--config/--log-level/--log-format/-v/-q/--no-color``.

    With ``suppress=True`` (used for subcommands) unset options leave no value,
    so ``us-proxy -v vpn start`` and ``us-proxy vpn start -v`` agree.  Option
    strings a subcommand already owns are skipped.
    """

    def default(value: Any) -> Any:
        return argparse.SUPPRESS if suppress else value

    specs: List[Tuple[Tuple[str, ...], Dict[str, Any]]] = [
        (("--profile",), dict(
            dest="global_profile", metavar="NAME", default=default(None),
            help="apply a named profile from the config file "
                 f"(env: {ENV_PROFILE}; see 'us-proxy profile list')")),
        (("--config",), dict(
            dest="global_config", metavar="PATH", default=default(None),
            help=f"config file (env: {ENV_CONFIG}; default: ~/.config/us-proxy/config.toml)")),
        (("--log-level",), dict(
            dest="global_log_level", choices=LEVELS, default=default(None),
            help="log verbosity (default: warning)")),
        (("--log-format",), dict(
            dest="global_log_format", choices=FORMATS, default=default(None),
            help="log as plain text or JSON lines (default: text)")),
        (("-v", "--verbose"), dict(
            dest="global_verbose", action="count", default=default(0),
            help="more log output (-vv for debug)")),
        (("-q", "--quiet"), dict(
            dest="global_quiet", action="count", default=default(0),
            help="less log output")),
        (("--no-color",), dict(
            dest="global_no_color", action="store_true", default=default(False),
            help="disable ANSI colour (also honours NO_COLOR)")),
    ]
    taken = parser._option_string_actions  # noqa: SLF001 - argparse has no public view
    for strings, kwargs in specs:
        if any(s in taken for s in strings):
            continue
        parser.add_argument(*strings, **kwargs)


def _subparsers_action(parser: argparse.ArgumentParser) -> Optional[argparse._SubParsersAction]:
    for action in parser._actions:  # noqa: SLF001
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            return action
    return None


def iter_parsers(
    parser: argparse.ArgumentParser, path: Tuple[str, ...] = ()
) -> Iterator[Tuple[Tuple[str, ...], argparse.ArgumentParser]]:
    """Yield ``(command path, parser)`` for the whole tree, root first.

    Aliases are skipped so each parser appears once.
    """
    yield path, parser
    action = _subparsers_action(parser)
    if action is None:
        return
    seen: Set[int] = set()
    for name, child in action.choices.items():
        if id(child) in seen:
            continue
        seen.add(id(child))
        yield from iter_parsers(child, path + (name,))


def propagate_global_arguments(parser: argparse.ArgumentParser) -> None:
    """Accept the global options after any subcommand too."""
    for path, child in iter_parsers(parser):
        if path:
            add_global_arguments(child, suppress=True)


def _selected(
    parser: argparse.ArgumentParser, namespace: argparse.Namespace
) -> Tuple[Tuple[str, ...], List[argparse.ArgumentParser]]:
    """The command path chosen in ``namespace`` and the parsers along it."""
    path: List[str] = []
    chain = [parser]
    current = parser
    while True:
        action = _subparsers_action(current)
        if action is None or action.dest in (None, argparse.SUPPRESS):
            break
        name = getattr(namespace, action.dest, None)
        if not name or name not in action.choices:
            break
        current = action.choices[name]
        path.append(name)
        chain.append(current)
    return tuple(path), chain


class _Unset:
    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<unset>"


_UNSET = _Unset()
_STORE_TYPES: Tuple[type, ...] = (
    argparse._StoreAction,  # noqa: SLF001
    argparse._StoreConstAction,  # noqa: SLF001 - includes store_true/store_false
    argparse.BooleanOptionalAction,
)


def explicit_dests(
    parser: argparse.ArgumentParser, argv: Sequence[str]
) -> Set[str]:
    """Destinations of options the user actually typed in ``argv``.

    Every store-style option default in the tree is swapped for a sentinel,
    ``argv`` is parsed again, and anything not left at the sentinel was given
    explicitly.  Defaults are restored afterwards.  ``argv`` must already be
    known to parse cleanly.
    """
    saved: List[Tuple[argparse.Action, Any]] = []
    for _path, child in iter_parsers(parser):
        for action in child._actions:  # noqa: SLF001
            if (
                action.option_strings
                and isinstance(action, _STORE_TYPES)
                and action.default is not argparse.SUPPRESS
            ):
                saved.append((action, action.default))
                action.default = _UNSET
    try:
        namespace, _extra = parser.parse_known_args(list(argv))
    except SystemExit:  # pragma: no cover - argv parsed fine the first time
        return set()
    finally:
        for action, value in saved:
            action.default = value
    dests = {action.dest for action, _ in saved}
    return {d for d in dests if getattr(namespace, d, _UNSET) is not _UNSET}


def _in_scope(setting: Setting, path: Tuple[str, ...]) -> bool:
    return any(path[: len(scope)] == scope for scope in setting.scopes)


def apply_to_namespace(
    parser: argparse.ArgumentParser,
    namespace: argparse.Namespace,
    layers: Layers,
    explicit: Set[str],
) -> Dict[str, str]:
    """Fill non-explicit arguments from ``layers``; return ``{dest: source}``.

    Only arguments that exist on the selected command (or its parents) and
    fall inside the setting's scope are touched, so a ``port`` in the config
    sets ``start --port`` but never ``gateway --port``.
    """
    path, chain = _selected(parser, namespace)
    actions: Dict[str, argparse.Action] = {}
    for child in chain:
        for candidate in child._actions:  # noqa: SLF001
            if candidate.option_strings:
                actions.setdefault(candidate.dest, candidate)
    applied: Dict[str, str] = {}
    for setting in SETTINGS:
        action = actions.get(setting.dest)
        if action is None or setting.dest in explicit or not _in_scope(setting, path):
            continue
        found = layers.lookup(setting.name)
        if found is None:
            continue
        value, source = found
        if setting.invert:
            value = not value
        if action.choices is not None and value not in action.choices:
            raise ConfigError(
                f"{setting.key} = {format_value(value)!r} from {source} is not valid "
                f"for '{' '.join(path)}' (choose from {', '.join(map(str, action.choices))})"
            )
        setattr(namespace, setting.dest, value)
        applied[setting.dest] = source
    return applied


# ---------------------------------------------------------------------------
# did-you-mean suggestions
# ---------------------------------------------------------------------------

_INVALID_CHOICE = re.compile(r"argument (.+?): invalid choice: (['\"])(.*?)\2")
_UNRECOGNIZED = re.compile(r"unrecognized arguments: (.*)")


def _suggest(word: str, candidates: Sequence[str]) -> List[str]:
    lowered = word.lower()
    prefix = [c for c in candidates if c.startswith(lowered)] if lowered else []
    close = difflib.get_close_matches(lowered, list(candidates), n=3, cutoff=0.6)
    out: List[str] = []
    for item in close + prefix:
        if item not in out:
            out.append(item)
    return out[:3]


def _hint(matches: Sequence[str]) -> str:
    if len(matches) == 1:
        return f"did you mean '{matches[0]}'?"
    return "did you mean one of: " + ", ".join(f"'{m}'" for m in matches) + "?"


def suggestion_for(
    parser: argparse.ArgumentParser, message: str, root: argparse.ArgumentParser
) -> Optional[str]:
    """A "did you mean" hint for an argparse error ``message``, if any."""
    if "did you mean" in message.lower() or "maybe you meant" in message.lower():
        return None
    match = _INVALID_CHOICE.search(message)
    if match:
        name, value = match.group(1), match.group(3)
        for action in parser._actions:  # noqa: SLF001
            if action.choices is None:
                continue
            if argparse._get_action_name(action) != name:  # noqa: SLF001
                continue
            matches = _suggest(value, [str(c) for c in action.choices])
            return _hint(matches) if matches else None
        return None
    match = _UNRECOGNIZED.search(message)
    if match:
        options: Set[str] = set()
        for _path, child in iter_parsers(root):
            options.update(s for s in child._option_string_actions if s.startswith("--"))  # noqa: SLF001
        commands = [name for path, _ in iter_parsers(root) for name in path[-1:]]
        hints = []
        for token in match.group(1).split():
            word = token.split("=", 1)[0]
            pool = sorted(options) if word.startswith("-") else sorted(set(commands))
            found = _suggest(word, pool)
            if found:
                hints.append(f"{word}: {_hint(found)}")
        return "; ".join(hints) or None
    return None


def install_suggestions(parser: argparse.ArgumentParser) -> None:
    """Make every parser in the tree append did-you-mean hints to its errors."""
    for _path, child in iter_parsers(parser):
        # Overrides this one parser instance's bound method, not the class.
        setattr(child, "error", _suggesting_error(child, parser))


def _suggesting_error(
    child: argparse.ArgumentParser, root: argparse.ArgumentParser
) -> Callable[[str], NoReturn]:
    """``child.error`` that appends a did-you-mean hint before exiting."""
    original = child.error

    def error(message: str) -> NoReturn:
        hint = suggestion_for(child, message, root)
        original(f"{message}\n{hint}" if hint else message)

    return error


def warn(message: str) -> None:
    print(f"Warning: {message}", file=sys.stderr)
