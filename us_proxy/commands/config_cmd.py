"""``us-proxy config``: inspect and edit the TOML config file.

``path`` prints where the file lives, ``show`` prints the effective settings
with their source plus the file itself, ``get``/``set``/``unset`` edit one
dotted key (short names such as ``port`` work too), ``init`` writes a
commented starter file and ``edit`` opens it in ``$VISUAL``/``$EDITOR``.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

from .. import config as cfg

__all__ = ["register"]


def _path(args: argparse.Namespace) -> Path:
    return cfg.config_path(getattr(args, "global_config", None))


def _load(args: argparse.Namespace) -> Dict[str, Any]:
    return cfg.load_config(_path(args))


def _error(message: str) -> int:
    print(f"Error: {message}", file=sys.stderr)
    return 1


def _cmd_path(args: argparse.Namespace) -> int:
    print(_path(args))
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    path = _path(args)
    try:
        layers = cfg.load_layers(path, getattr(args, "global_profile", None))
    except cfg.ConfigError as exc:
        return _error(str(exc))
    effective = layers.effective()
    problems = cfg.validate_config(layers.data)
    if args.json:
        payload = {
            "path": str(path),
            "exists": path.exists(),
            "profile": layers.profile_name,
            "profile_source": layers.profile_source,
            "profiles": cfg.profile_names(layers.data),
            "effective": {
                name: {"value": value, "source": source}
                for name, (value, source) in effective.items()
            },
            "config": layers.data,
            "problems": problems,
        }
        print(json.dumps(payload, indent=2, sort_keys=False, default=str))
        return 0
    state = "" if path.exists() else "  (not created yet; run 'us-proxy config init')"
    print(f"Config file : {path}{state}")
    if layers.profile_name:
        print(f"Profile     : {layers.profile_name} (from {layers.profile_source})")
    else:
        print("Profile     : none")
    print("")
    print("Effective settings (command-line flags still win):")
    width = max(len(s.key) for s in cfg.SETTINGS)
    for setting in cfg.SETTINGS:
        value, source = effective[setting.name]
        shown = "auto" if value is None else cfg.format_value(value)
        print(f"  {setting.key:<{width}}  {shown:<12} {source}")
    if layers.data:
        print("")
        print("File contents:")
        for line in cfg.dumps(layers.data).splitlines():
            print(f"  {line}")
    for problem in problems:
        print(f"Warning: {problem}", file=sys.stderr)
    return 0


def _cmd_get(args: argparse.Namespace) -> int:
    try:
        data = _load(args)
    except cfg.ConfigError as exc:
        return _error(str(exc))
    key, _setting = cfg.normalize_key(args.key)
    try:
        value = cfg.get_value(data, key)
    except KeyError:
        print(f"{key} is not set in {_path(args)}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(value, default=str))
    else:
        print(cfg.format_value(value))
    return 0


def _set_checked(data: Dict[str, Any], raw_key: str, raw_value: str) -> str:
    """Validate ``raw_key``/``raw_value`` and store them; return the dotted key."""
    key, setting = cfg.normalize_key(raw_key)
    parts = key.split(".")
    if key == cfg.DEFAULT_PROFILE_KEY:
        if raw_value not in cfg.profile_names(data):
            known = ", ".join(cfg.profile_names(data)) or "none defined"
            raise cfg.ConfigError(f"unknown profile {raw_value!r} (known: {known})")
        cfg.set_value(data, key, raw_value)
        return key
    if setting is None:
        known = ", ".join(s.key for s in cfg.SETTINGS)
        raise cfg.ConfigError(
            f"unknown key {raw_key!r}; known keys: {known}, default_profile, "
            "profiles.NAME.<short name>"
        )
    if parts[0] == cfg.PROFILES_KEY and not cfg._valid_profile_name(parts[1]):  # noqa: SLF001
        raise cfg.ConfigError(f"invalid profile name {parts[1]!r} (use letters, digits, - and _)")
    cfg.set_value(data, key, cfg.coerce(setting, raw_value))
    return key


def _cmd_set(args: argparse.Namespace) -> int:
    path = _path(args)
    try:
        data = cfg.load_config(path)
        key = _set_checked(data, args.key, args.value)
        cfg.save_config(data, path)
    except (cfg.ConfigError, OSError) as exc:
        return _error(str(exc))
    print(f"{key} = {cfg.format_value(cfg.get_value(data, key))}")
    return 0


def _cmd_unset(args: argparse.Namespace) -> int:
    path = _path(args)
    try:
        data = cfg.load_config(path)
    except cfg.ConfigError as exc:
        return _error(str(exc))
    key, _setting = cfg.normalize_key(args.key)
    if not cfg.unset_value(data, key):
        print(f"{key} is not set in {path}", file=sys.stderr)
        return 1
    try:
        cfg.save_config(data, path)
    except OSError as exc:
        return _error(str(exc))
    print(f"Removed {key}")
    return 0


def _write_template(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(cfg.template(), encoding="utf-8")


def _cmd_init(args: argparse.Namespace) -> int:
    path = _path(args)
    if path.exists() and not args.force:
        print(f"{path} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    try:
        _write_template(path)
    except OSError as exc:
        return _error(str(exc))
    print(f"Wrote {path}")
    return 0


def _editor_command() -> List[str]:
    for var in ("VISUAL", "EDITOR"):
        value = os.environ.get(var, "").strip()
        if value:
            return shlex.split(value, posix=os.name != "nt")
    return ["notepad"] if os.name == "nt" else ["vi"]


def _cmd_edit(args: argparse.Namespace) -> int:
    path = _path(args)
    try:
        if not path.exists():
            _write_template(path)
        code = subprocess.call(_editor_command() + [str(path)])
    except OSError as exc:
        return _error(f"cannot start editor: {exc}")
    if code != 0:
        return _error(f"editor exited with status {code}")
    try:
        problems = cfg.validate_config(cfg.load_config(path))
    except cfg.ConfigError as exc:
        return _error(str(exc))
    for problem in problems:
        print(f"Warning: {problem}", file=sys.stderr)
    return 0


def _cmd_keys(args: argparse.Namespace) -> int:
    width = max(len(s.key) for s in cfg.SETTINGS)
    for setting in cfg.SETTINGS:
        extra = f" ({', '.join(setting.choices)})" if setting.choices else ""
        print(f"{setting.key:<{width}}  {setting.env:<22} {setting.help}{extra}")
    return 0


def register(subparsers: "argparse._SubParsersAction") -> None:
    config = subparsers.add_parser(
        "config",
        help="show or edit the config file (defaults, profiles)",
        description=(
            "Manage the TOML config file.  Keys are dotted (proxy.port) or short "
            "(port); profiles use profiles.NAME.<short name>."
        ),
    )
    config.set_defaults(lenient_config=True)
    sub = config.add_subparsers(dest="config_command", metavar="<subcommand>")

    path = sub.add_parser("path", help="print the config file location")
    path.set_defaults(func=_cmd_path)

    show = sub.add_parser("show", help="show effective settings and the file contents")
    show.add_argument("--json", action="store_true", help="output machine-readable JSON")
    show.set_defaults(func=_cmd_show)

    get = sub.add_parser("get", help="print one value from the file")
    get.add_argument("key", help="dotted key such as proxy.port or country")
    get.add_argument("--json", action="store_true", help="output the value as JSON")
    get.set_defaults(func=_cmd_get)

    set_ = sub.add_parser("set", help="validate and store one value")
    set_.add_argument("key", help="dotted key such as proxy.port or profiles.work.country")
    set_.add_argument("value", help="new value (true/false for switches)")
    set_.set_defaults(func=_cmd_set)

    unset = sub.add_parser("unset", help="remove one value")
    unset.add_argument("key", help="dotted key to remove")
    unset.set_defaults(func=_cmd_unset)

    init = sub.add_parser("init", help="write a commented starter config file")
    init.add_argument("--force", action="store_true", help="overwrite an existing file")
    init.set_defaults(func=_cmd_init)

    edit = sub.add_parser("edit", help="open the config file in $VISUAL/$EDITOR")
    edit.set_defaults(func=_cmd_edit)

    keys = sub.add_parser("keys", help="list every known key and its environment variable")
    keys.set_defaults(func=_cmd_keys)
