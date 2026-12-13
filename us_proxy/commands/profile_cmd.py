"""``us-proxy profile``: manage named profiles in the TOML config file.

A profile is a ``[profiles.NAME]`` table holding settings by short name
(``country``, ``mode``, ``port`` ...).  ``--profile NAME`` applies one for a
single run; ``default_profile`` in the file applies one when ``--profile`` is
not given.  ``list``/``show`` read the file, ``create``/``delete``/``use``
rewrite it (comments are not preserved, as with ``config set``).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .. import config as cfg

__all__ = ["register"]


def _path(args: argparse.Namespace) -> Path:
    return cfg.config_path(getattr(args, "global_config", None))


def _error(message: str) -> int:
    print(f"Error: {message}", file=sys.stderr)
    return 1


def _profiles_table(data: Dict[str, Any]) -> Dict[str, Any]:
    profiles = data.get(cfg.PROFILES_KEY)
    return profiles if isinstance(profiles, dict) else {}


def _raw_settings(data: Dict[str, Any], name: str) -> Dict[str, Any]:
    table = _profiles_table(data).get(name)
    if not isinstance(table, dict):
        return {}
    return dict(cfg._flatten(table))  # noqa: SLF001 - shared helper


def _require_profile(data: Dict[str, Any], name: str) -> None:
    if name not in cfg.profile_names(data):
        known = ", ".join(cfg.profile_names(data)) or "none defined"
        raise cfg.ConfigError(f"unknown profile {name!r} (known: {known})")


def _load_for_write(path: Path) -> Dict[str, Any]:
    try:
        return cfg.load_config(path)
    except cfg.ConfigError as exc:
        raise cfg.ConfigError(
            f"{exc}\nFix the file first ('us-proxy config edit'); "
            "refusing to overwrite it."
        ) from None


# ---------------------------------------------------------------------------
# list / show
# ---------------------------------------------------------------------------


def _cmd_list(args: argparse.Namespace) -> int:
    path = _path(args)
    try:
        data = cfg.load_config(path)
    except cfg.ConfigError as exc:
        return _error(str(exc))
    default = data.get(cfg.DEFAULT_PROFILE_KEY)
    default = default if isinstance(default, str) else None
    names = cfg.profile_names(data)
    if args.json:
        payload = {
            "path": str(path),
            "default_profile": default,
            "profiles": [
                {
                    "name": name,
                    "default": name == default,
                    "settings": _raw_settings(data, name),
                }
                for name in names
            ],
        }
        print(json.dumps(payload, indent=2, default=str))
        return 0
    if not names:
        print(f"No profiles defined in {path}")
        print("Create one with: us-proxy profile create NAME --country CC")
        return 0
    for name in names:
        marker = "*" if name == default else " "
        settings = _raw_settings(data, name)
        summary = ", ".join(f"{k}={cfg.format_value(v)}" for k, v in settings.items())
        print(f"{marker} {name:<16} {summary or '(empty)'}")
    if default and default not in names:
        print(f"Warning: default_profile {default!r} is not defined", file=sys.stderr)
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    path = _path(args)
    try:
        data = cfg.load_config(path)
        _require_profile(data, args.name)
        settings = cfg.profile_settings(data, args.name)
        layers = cfg.load_layers(path, args.name)
    except cfg.ConfigError as exc:
        return _error(str(exc))
    default = data.get(cfg.DEFAULT_PROFILE_KEY)
    effective = layers.effective()
    if args.json:
        payload = {
            "name": args.name,
            "default": default == args.name,
            "settings": settings,
            "effective": {
                key: {"value": value, "source": source}
                for key, (value, source) in effective.items()
            },
        }
        print(json.dumps(payload, indent=2, default=str))
        return 0
    suffix = " (default)" if default == args.name else ""
    print(f"Profile {args.name}{suffix}")
    if settings:
        for key, value in settings.items():
            print(f"  {key} = {cfg.format_value(value)}")
    else:
        print("  (no settings)")
    print("")
    print("Effective settings with this profile (command-line flags still win):")
    width = max(len(s.key) for s in cfg.SETTINGS)
    for setting in cfg.SETTINGS:
        value, source = effective[setting.name]
        shown = "auto" if value is None else cfg.format_value(value)
        print(f"  {setting.key:<{width}}  {shown:<12} {source}")
    return 0


# ---------------------------------------------------------------------------
# create / delete / use
# ---------------------------------------------------------------------------


def _requested(args: argparse.Namespace) -> List[Tuple[str, str]]:
    """``(key, raw value)`` pairs from the flags, in a stable order."""
    pairs: List[Tuple[str, str]] = []
    for flag, key in (
        ("p_country", "country"),
        ("p_mode", "mode"),
        ("p_port", "port"),
        ("p_provider", "provider"),
        ("p_killswitch", "killswitch"),
    ):
        value = getattr(args, flag, None)
        if value is not None:
            pairs.append((key, str(value)))
    for item in args.set or []:
        key, sep, value = item.partition("=")
        if not sep or not key.strip():
            raise cfg.ConfigError(f"--set expects KEY=VALUE, got {item!r}")
        pairs.append((key.strip(), value))
    return pairs


def _cmd_create(args: argparse.Namespace) -> int:
    name = args.name
    if not cfg._valid_profile_name(name):  # noqa: SLF001
        return _error(f"invalid profile name {name!r} (use letters, digits, - and _)")
    path = _path(args)
    try:
        data = _load_for_write(path)
        updates: Dict[str, Any] = {}
        for key, raw in _requested(args):
            setting = cfg.find_setting(key)
            if setting is None:
                known = ", ".join(s.name for s in cfg.SETTINGS)
                raise cfg.ConfigError(f"unknown setting {key!r} (known: {known})")
            updates[setting.name] = cfg.coerce(setting, raw)
    except cfg.ConfigError as exc:
        return _error(str(exc))
    existed = name in cfg.profile_names(data)
    profiles = data.get(cfg.PROFILES_KEY)
    if not isinstance(profiles, dict):
        profiles = {}
        data[cfg.PROFILES_KEY] = profiles
    table = profiles.get(name)
    if not isinstance(table, dict):
        table = {}
        profiles[name] = table
    table.update(updates)
    try:
        cfg.save_config(data, path)
    except OSError as exc:
        return _error(str(exc))
    verb = "Updated" if existed else "Created"
    print(f"{verb} profile {name} in {path}")
    for key, value in table.items():
        if not isinstance(value, dict):
            print(f"  {key} = {cfg.format_value(value)}")
    return 0


def _cmd_delete(args: argparse.Namespace) -> int:
    path = _path(args)
    try:
        data = _load_for_write(path)
        _require_profile(data, args.name)
    except cfg.ConfigError as exc:
        return _error(str(exc))
    cfg.unset_value(data, f"{cfg.PROFILES_KEY}.{args.name}")
    cleared = data.get(cfg.DEFAULT_PROFILE_KEY) == args.name
    if cleared:
        del data[cfg.DEFAULT_PROFILE_KEY]
    try:
        cfg.save_config(data, path)
    except OSError as exc:
        return _error(str(exc))
    print(f"Deleted profile {args.name}")
    if cleared:
        print("Cleared default_profile")
    return 0


def _cmd_use(args: argparse.Namespace) -> int:
    if bool(args.name) == bool(args.none):
        return _error("give a profile name or --none")
    path = _path(args)
    try:
        data = _load_for_write(path)
        if args.name:
            _require_profile(data, args.name)
    except cfg.ConfigError as exc:
        return _error(str(exc))
    if args.none:
        if cfg.DEFAULT_PROFILE_KEY not in data:
            print("No default profile set")
            return 0
        del data[cfg.DEFAULT_PROFILE_KEY]
        message = "Cleared default_profile"
    else:
        data[cfg.DEFAULT_PROFILE_KEY] = args.name
        message = f"Default profile is now {args.name}"
    try:
        cfg.save_config(data, path)
    except OSError as exc:
        return _error(str(exc))
    print(message)
    return 0


def _cmd_help(parser: argparse.ArgumentParser):
    def handler(_args: argparse.Namespace) -> int:
        parser.print_help()
        return 1

    return handler


def register(subparsers: "argparse._SubParsersAction") -> None:
    profile = subparsers.add_parser(
        "profile",
        help="list, create and select named config profiles",
        description=(
            "Manage [profiles.NAME] tables in the config file.  Apply one with "
            "--profile NAME, or make it the default with 'profile use NAME'."
        ),
    )
    profile.set_defaults(lenient_config=True, func=_cmd_help(profile))
    sub = profile.add_subparsers(dest="profile_command", metavar="<subcommand>")

    list_ = sub.add_parser("list", help="list profiles (* marks default_profile)")
    list_.add_argument("--json", action="store_true", help="output machine-readable JSON")
    list_.set_defaults(func=_cmd_list)

    show = sub.add_parser("show", help="show a profile and the settings it produces")
    show.add_argument("name", help="profile name")
    show.add_argument("--json", action="store_true", help="output machine-readable JSON")
    show.set_defaults(func=_cmd_show)

    create = sub.add_parser("create", help="create or update a profile")
    create.add_argument("name", help="profile name (letters, digits, - and _)")
    # Distinct dests keep config.apply_to_namespace from filling these from
    # the environment or the active profile.
    create.add_argument("--country", dest="p_country", metavar="CC",
                        help="egress country code or name")
    create.add_argument("--mode", dest="p_mode", choices=cfg.PROXY_MODES,
                        help="proxy upstream strategy")
    create.add_argument("--port", dest="p_port", type=int, metavar="PORT",
                        help="local proxy listen port")
    create.add_argument("--provider", dest="p_provider", metavar="ID",
                        help="OpenVPN provider id or auto")
    create.add_argument("--killswitch", dest="p_killswitch", choices=("on", "off"),
                        help="pf kill switch for vpn start")
    create.add_argument("--set", action="append", metavar="KEY=VALUE",
                        help="any other setting by short name (repeatable)")
    create.set_defaults(func=_cmd_create)

    delete = sub.add_parser("delete", help="remove a profile")
    delete.add_argument("name", help="profile name")
    delete.set_defaults(func=_cmd_delete)

    use = sub.add_parser("use", help="set or clear default_profile")
    use.add_argument("name", nargs="?", help="profile to apply by default")
    use.add_argument("--none", action="store_true", help="clear default_profile")
    use.set_defaults(func=_cmd_use)
