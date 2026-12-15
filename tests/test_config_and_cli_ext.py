"""Offline tests for config.py, ``config``, ``profile`` and ``completion``."""

from __future__ import annotations

import argparse
import contextlib
import datetime
import io
import json
import os
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from unittest import mock

from us_proxy import cli
from us_proxy import config as cfg
from us_proxy.commands import completion_cmd


def _clean_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("US_PROXY_")}
    env.update(extra or {})
    return env


class _TempConfig(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "sub" / "config.toml"
        patcher = mock.patch.dict(os.environ, _clean_env({cfg.ENV_CONFIG: str(self.path)}),
                                  clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, text: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(text, encoding="utf-8")

    def data(self) -> dict:
        return tomllib.loads(self.path.read_text(encoding="utf-8"))

    def run_cli(self, *argv: str) -> Tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(list(argv))
            except SystemExit as exc:  # argparse errors
                code = int(exc.code or 0)
        return code, out.getvalue(), err.getvalue()


# ---------------------------------------------------------------------------
# config.py
# ---------------------------------------------------------------------------


class DumpsTests(unittest.TestCase):
    def roundtrip(self, data: dict) -> dict:
        return tomllib.loads(cfg.dumps(data))

    def test_roundtrip_scalars_lists_and_nested_tables(self) -> None:
        data = {
            "country": "US",
            "default_profile": "work",
            "flag": True,
            "ratio": 0.5,
            "items": [1, 2, 3],
            "names": ["a", "b c"],
            "proxy": {"port": 8080, "mode": "auto"},
            "profiles": {"work": {"country": "SG"}, "my-home": {"port": 9000}},
        }
        self.assertEqual(self.roundtrip(data), data)

    def test_root_scalars_written_before_tables(self) -> None:
        text = cfg.dumps({"proxy": {"port": 1}, "country": "US"})
        self.assertLess(text.index("country"), text.index("[proxy]"))
        self.assertEqual(tomllib.loads(text), {"proxy": {"port": 1}, "country": "US"})

    def test_string_escapes_roundtrip(self) -> None:
        value = 'quote " back \\ nl \n tab \t cr \r bell \x07 del \x7f é'
        self.assertEqual(self.roundtrip({"s": value})["s"], value)

    def test_odd_keys_are_quoted(self) -> None:
        data = {"a.b": 1, "sp ace": {"x y": "z"}, "": 2}
        self.assertEqual(self.roundtrip(data), data)

    def test_empty_table_survives_roundtrip(self) -> None:
        data = {"profiles": {"empty": {}, "full": {"mode": "tor"}}}
        self.assertEqual(self.roundtrip(data), data)

    def test_dates_roundtrip(self) -> None:
        data = tomllib.loads(
            "d = 2024-01-02\nt = 03:04:05\ndt = 2024-01-02T03:04:05+00:00\n"
        )
        self.assertIsInstance(data["d"], datetime.date)
        self.assertEqual(self.roundtrip(data), data)

    def test_special_floats(self) -> None:
        text = cfg.dumps({"a": float("inf"), "b": float("-inf")})
        self.assertEqual(tomllib.loads(text), {"a": float("inf"), "b": float("-inf")})
        self.assertIn("nan", cfg.dumps({"c": float("nan")}))

    def test_rejects_unsupported(self) -> None:
        with self.assertRaises(TypeError):
            cfg.dumps({"a": [{"x": 1}]})
        with self.assertRaises(TypeError):
            cfg.dumps({"a": object()})

    def test_empty_document(self) -> None:
        self.assertEqual(cfg.dumps({}), "")

    def test_template_parses_and_mentions_every_setting(self) -> None:
        text = cfg.template()
        # Section headers stay live so uncommenting a line just works.
        self.assertEqual(tomllib.loads(text), {"proxy": {}, "vpn": {}, "log": {}})
        self.assertEqual(cfg.config_settings(tomllib.loads(text)), {})
        for setting in cfg.SETTINGS:
            self.assertIn(setting.key.rpartition(".")[2], text)


class ValueTests(unittest.TestCase):
    def test_find_setting_by_name_key_and_dash(self) -> None:
        self.assertEqual(cfg.find_setting("port").key, "proxy.port")
        self.assertEqual(cfg.find_setting("proxy.port").name, "port")
        self.assertEqual(cfg.find_setting("pool-size").name, "pool_size")
        self.assertIsNone(cfg.find_setting("nope"))

    def test_coerce(self) -> None:
        port = cfg.find_setting("port")
        self.assertEqual(cfg.coerce(port, " 9000 "), 9000)
        for bad in ("x", 70000, -1, True, 1.5):
            with self.assertRaises(cfg.ConfigError):
                cfg.coerce(port, bad)
        ks = cfg.find_setting("killswitch")
        self.assertFalse(cfg.coerce(ks, "off"))
        self.assertTrue(cfg.coerce(ks, "Yes"))
        with self.assertRaises(cfg.ConfigError):
            cfg.coerce(ks, "maybe")
        mode = cfg.find_setting("mode")
        self.assertEqual(cfg.coerce(mode, "TOR"), "tor")
        with self.assertRaises(cfg.ConfigError):
            cfg.coerce(mode, "fast")
        with self.assertRaises(cfg.ConfigError):
            cfg.coerce(cfg.find_setting("host"), "  ")
        with self.assertRaises(cfg.ConfigError):
            cfg.coerce(cfg.find_setting("servers"), 0)

    def test_coerce_country_normalizes(self) -> None:
        self.assertEqual(cfg.coerce(cfg.find_setting("country"), "us"), "US")

    def test_normalize_key(self) -> None:
        self.assertEqual(cfg.normalize_key("port")[0], "proxy.port")
        self.assertEqual(cfg.normalize_key("profiles.w.proxy.port")[0], "profiles.w.port")
        self.assertEqual(cfg.normalize_key("default_profile"), ("default_profile", None))
        self.assertEqual(cfg.normalize_key("x.y"), ("x.y", None))

    def test_get_set_unset(self) -> None:
        data: dict = {}
        cfg.set_value(data, "a.b.c", 1)
        self.assertEqual(cfg.get_value(data, "a.b.c"), 1)
        with self.assertRaises(KeyError):
            cfg.get_value(data, "a.x")
        self.assertTrue(cfg.unset_value(data, "a.b.c"))
        self.assertEqual(data, {})
        self.assertFalse(cfg.unset_value(data, "a.b.c"))

    def test_validate_config_reports_unknown_and_bad(self) -> None:
        problems = cfg.validate_config({
            "bogus": 1,
            "proxy": {"port": "x"},
            "profiles": {"w": {"wat": 1}, "flat": 3},
            "default_profile": "missing",
        })
        joined = "\n".join(problems)
        self.assertIn("bogus: unknown key", joined)
        self.assertIn("proxy.port", joined)
        self.assertIn("profiles.w.wat: unknown key", joined)
        self.assertIn("profiles.flat: profiles must be tables", joined)
        self.assertIn("'missing' is not defined", joined)
        self.assertEqual(cfg.validate_config({"proxy": {"port": 1}}), [])

    def test_unknown_keys_ignored_when_collecting(self) -> None:
        self.assertEqual(cfg.config_settings({"bogus": 1, "proxy": {"port": 1}}), {"port": 1})

    def test_profile_accepts_sections_and_short_names(self) -> None:
        data = {"profiles": {"w": {"country": "SG", "proxy": {"port": 1234}}}}
        self.assertEqual(cfg.profile_settings(data, "w"), {"country": "SG", "port": 1234})
        with self.assertRaises(cfg.ConfigError):
            cfg.profile_settings(data, "nope")


class ConfigPathTests(unittest.TestCase):
    def test_precedence(self) -> None:
        self.assertEqual(cfg.config_path("/x/y.toml", {}), Path("/x/y.toml"))
        self.assertEqual(cfg.config_path(None, {cfg.ENV_CONFIG: "/e.toml"}), Path("/e.toml"))
        if os.name != "nt":
            self.assertEqual(
                cfg.config_path(None, {"XDG_CONFIG_HOME": "/xdg"}),
                Path("/xdg/us-proxy/config.toml"),
            )


class LoadLayersTests(_TempConfig):
    FILE = (
        'country = "US"\n'
        'default_profile = "home"\n'
        "[proxy]\nport = 1000\nmode = \"direct\"\nhost = \"0.0.0.0\"\n"
        "[profiles.home]\nport = 2000\nmode = \"pool\"\n"
        "[profiles.work]\nport = 3000\n"
    )

    def test_missing_file_is_empty(self) -> None:
        layers = cfg.load_layers(self.path, environ={})
        self.assertEqual(layers.data, {})
        self.assertIsNone(layers.profile_name)
        self.assertEqual(layers.effective()["port"], (8080, "default"))

    def test_precedence_env_profile_default_profile_file(self) -> None:
        self.write(self.FILE)
        # default_profile applies over the file
        layers = cfg.load_layers(self.path, environ={})
        self.assertEqual(layers.profile_name, "home")
        self.assertEqual(layers.profile_source, "default_profile")
        self.assertEqual(layers.lookup("port"), (2000, "profile home"))
        self.assertEqual(layers.lookup("host"), ("0.0.0.0", "config"))
        # --profile beats default_profile
        layers = cfg.load_layers(self.path, "work", environ={})
        self.assertEqual(layers.lookup("port"), (3000, "profile work"))
        self.assertEqual(layers.lookup("mode"), ("direct", "config"))
        # env profile when no --profile
        layers = cfg.load_layers(self.path, environ={cfg.ENV_PROFILE: "work"})
        self.assertEqual(layers.profile_source, f"env {cfg.ENV_PROFILE}")
        # US_PROXY_* beats every profile
        layers = cfg.load_layers(self.path, "work", environ={"US_PROXY_PORT": "4000"})
        self.assertEqual(layers.lookup("port"), (4000, "env US_PROXY_PORT"))
        self.assertIsNone(layers.lookup("provider"))

    def test_unknown_explicit_profile_raises(self) -> None:
        self.write(self.FILE)
        with self.assertRaises(cfg.ConfigError):
            cfg.load_layers(self.path, "nope", environ={}, strict=False)

    def test_stale_default_profile_warns(self) -> None:
        self.write('default_profile = "gone"\n')
        layers = cfg.load_layers(self.path, environ={})
        self.assertIsNone(layers.profile_name)
        self.assertTrue(any("gone" in w for w in layers.warnings))

    def test_invalid_default_profile_warns_when_lenient(self) -> None:
        self.write('default_profile = "bad"\n[profiles.bad]\nport = "x"\n')
        with self.assertRaises(cfg.ConfigError):
            cfg.load_layers(self.path, environ={})
        layers = cfg.load_layers(self.path, environ={}, strict=False)
        self.assertIsNone(layers.profile_name)
        self.assertTrue(any("ignoring default_profile" in w for w in layers.warnings))

    def test_corrupt_toml(self) -> None:
        self.write("this is = = not toml\n")
        with self.assertRaises(cfg.ConfigError):
            cfg.load_layers(self.path, environ={})
        layers = cfg.load_layers(self.path, environ={"US_PROXY_PORT": "5"}, strict=False)
        self.assertEqual(layers.data, {})
        self.assertEqual(layers.lookup("port"), (5, "env US_PROXY_PORT"))
        self.assertTrue(any("ignoring config file" in w for w in layers.warnings))

    def test_invalid_utf8_is_config_error(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_bytes(b"a = \"\xff\"\n")
        with self.assertRaises(cfg.ConfigError):
            cfg.load_config(self.path)

    def test_bad_env_value(self) -> None:
        with self.assertRaises(cfg.ConfigError):
            cfg.env_settings({"US_PROXY_PORT": "abc"})
        self.assertEqual(cfg.env_settings({"US_PROXY_PORT": "  "}), {})
        self.assertEqual(cfg.env_settings({"US_PROXY_KILLSWITCH": "off"}), {"killswitch": False})


class ArgparseIntegrationTests(_TempConfig):
    def parser(self) -> argparse.ArgumentParser:
        parser = cli.build_parser()
        cfg.propagate_global_arguments(parser)
        return parser

    def test_explicit_dests(self) -> None:
        parser = self.parser()
        argv = ["start", "--port", "9", "--log-level", "debug"]
        self.assertEqual(cfg.explicit_dests(parser, argv), {"port", "global_log_level"})
        self.assertNotIn("port", cfg.explicit_dests(parser, ["start"]))
        # defaults are restored afterwards
        self.assertEqual(parser.parse_args(["start"]).port, 8080)

    def test_global_option_after_subcommand(self) -> None:
        parser = self.parser()
        argv = ["vpn", "start", "--log-level", "info"]
        parsed = parser.parse_args(argv)
        self.assertEqual(parsed.global_log_level, "info")
        self.assertIn("global_log_level", cfg.explicit_dests(parser, argv))

    def test_apply_to_namespace_respects_explicit_and_scope(self) -> None:
        self.write("[proxy]\nport = 1111\nmode = \"tor\"\n[vpn]\nkillswitch = false\n")
        parser = self.parser()
        layers = cfg.load_layers(self.path, environ={})
        argv = ["start", "--mode", "direct"]
        ns = parser.parse_args(argv)
        applied = cfg.apply_to_namespace(parser, ns, layers, cfg.explicit_dests(parser, argv))
        self.assertEqual(ns.port, 1111)
        self.assertEqual(ns.mode, "direct")
        self.assertEqual(applied["port"], "config")
        argv = ["vpn", "start"]
        ns = parser.parse_args(argv)
        cfg.apply_to_namespace(parser, ns, layers, cfg.explicit_dests(parser, argv))
        self.assertTrue(ns.no_killswitch)
        # proxy.port must not leak into gateway --port
        argv = ["gateway"]
        ns = parser.parse_args(argv)
        before = ns.port
        cfg.apply_to_namespace(parser, ns, layers, cfg.explicit_dests(parser, argv))
        self.assertEqual(ns.port, before)

    def test_install_suggestions(self) -> None:
        parser = self.parser()
        cfg.install_suggestions(parser)
        cases = [
            (["stat"], "did you mean"),
            (["start", "--mode", "tr"], "did you mean 'tor'?"),
            (["start", "--prot", "1"], "--port"),
            (["profil"], "'profile'"),
        ]
        for argv, needle in cases:
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
                parser.parse_args(argv)
            self.assertIn(needle, err.getvalue(), argv)

    def test_main_uses_profile_and_cli_wins(self) -> None:
        self.write("[profiles.w]\nport = 4321\n")
        seen: List[argparse.Namespace] = []

        def fake(args: argparse.Namespace) -> int:
            seen.append(args)
            return 0

        with mock.patch.object(cli, "_cmd_start", fake, create=True):
            parser_factory = cli.build_parser

            def build() -> argparse.ArgumentParser:
                parser = parser_factory()
                for path, child in cfg.iter_parsers(parser):
                    if path == ("start",):
                        child.set_defaults(func=fake)
                return parser

            with mock.patch.object(cli, "build_parser", build):
                code, _out, err = self.run_cli("--profile", "w", "start")
                self.assertEqual(code, 0, err)
                self.assertEqual(seen[-1].port, 4321)
                code, _out, _err = self.run_cli("--profile", "w", "start", "--port", "7")
                self.assertEqual(seen[-1].port, 7)
                with mock.patch.dict(os.environ, {"US_PROXY_PORT": "6"}):
                    self.run_cli("--profile", "w", "start")
                self.assertEqual(seen[-1].port, 6)
                code, _out, err = self.run_cli("--profile", "nope", "start")
                self.assertEqual(code, 2)
                self.assertIn("unknown profile", err)


# ---------------------------------------------------------------------------
# config command
# ---------------------------------------------------------------------------


class ConfigCommandTests(_TempConfig):
    def test_path(self) -> None:
        code, out, _ = self.run_cli("config", "path")
        self.assertEqual((code, out.strip()), (0, str(self.path)))
        other = Path(self._tmp.name) / "other.toml"
        code, out, _ = self.run_cli("--config", str(other), "config", "path")
        self.assertEqual(out.strip(), str(other))

    def test_init_and_force(self) -> None:
        code, out, _ = self.run_cli("config", "init")
        self.assertEqual(code, 0)
        self.assertTrue(self.path.exists())
        self.assertEqual(cfg.validate_config(self.data()), [])
        code, _out, err = self.run_cli("config", "init")
        self.assertEqual(code, 1)
        self.assertIn("--force", err)
        self.assertEqual(self.run_cli("config", "init", "--force")[0], 0)

    def test_set_get_unset(self) -> None:
        code, out, err = self.run_cli("config", "set", "port", "9000")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "proxy.port = 9000")
        self.assertEqual(self.data(), {"proxy": {"port": 9000}})
        self.assertEqual(self.run_cli("config", "get", "proxy.port")[1].strip(), "9000")
        self.assertEqual(self.run_cli("config", "get", "port", "--json")[1].strip(), "9000")
        self.run_cli("config", "set", "country", "us")
        self.assertEqual(self.run_cli("config", "get", "country", "--json")[1].strip(), '"US"')
        code, _out, err = self.run_cli("config", "set", "port", "nope")
        self.assertEqual(code, 1)
        self.assertIn("proxy.port", err)
        code, _out, err = self.run_cli("config", "set", "bogus", "1")
        self.assertEqual(code, 1)
        self.assertIn("unknown key", err)
        code, out, _ = self.run_cli("config", "unset", "port")
        self.assertEqual((code, out.strip()), (0, "Removed proxy.port"))
        self.assertEqual(self.data(), {"country": "US"})
        code, _out, err = self.run_cli("config", "unset", "port")
        self.assertEqual(code, 1)
        self.assertIn("not set", err)
        self.assertEqual(self.run_cli("config", "get", "port")[0], 1)

    def test_set_profile_keys_and_default_profile(self) -> None:
        code, _out, err = self.run_cli("config", "set", "default_profile", "w")
        self.assertEqual(code, 1)
        self.assertIn("unknown profile", err)
        self.assertEqual(self.run_cli("config", "set", "profiles.w.proxy.port", "1")[0], 0)
        self.assertEqual(self.data(), {"profiles": {"w": {"port": 1}}})
        self.assertEqual(self.run_cli("config", "set", "default_profile", "w")[0], 0)
        code, _out, err = self.run_cli("config", "set", "profiles.b@d.port", "1")
        self.assertEqual(code, 1)
        self.assertIn("invalid profile name", err)

    def test_show_text_and_json(self) -> None:
        self.write('[proxy]\nport = 1234\n[profiles.w]\nmode = "tor"\n')
        code, out, _ = self.run_cli("config", "show")
        self.assertEqual(code, 0)
        self.assertIn("proxy.port", out)
        self.assertIn("1234", out)
        self.assertIn("Profile     : none", out)
        code, out, _ = self.run_cli("--profile", "w", "config", "show", "--json")
        payload = json.loads(out)
        self.assertEqual(payload["effective"]["port"], {"value": 1234, "source": "config"})
        self.assertEqual(payload["effective"]["mode"]["source"], "profile w")
        self.assertEqual(payload["profiles"], ["w"])
        self.assertTrue(payload["exists"])

    def test_show_lists_problems_and_survives_corrupt_file(self) -> None:
        self.write("bogus = 1\n")
        code, _out, err = self.run_cli("config", "show")
        self.assertEqual(code, 0)
        self.assertIn("bogus: unknown key", err)
        self.write("x = = 1\n")
        # lenient: the config command still runs and reports the parse error
        code, _out, err = self.run_cli("config", "show")
        self.assertEqual(code, 1)
        self.assertIn("Error", err)
        self.assertEqual(self.run_cli("config", "path")[0], 0)

    def test_show_with_dates_does_not_crash(self) -> None:
        self.write("when = 2024-01-02\n")
        code, out, _ = self.run_cli("config", "show")
        self.assertEqual(code, 0)
        self.assertIn("when = 2024-01-02", out)
        self.assertEqual(self.run_cli("config", "set", "port", "1")[0], 0)
        self.assertEqual(self.data()["when"], datetime.date(2024, 1, 2))

    def test_keys(self) -> None:
        code, out, _ = self.run_cli("config", "keys")
        self.assertEqual(code, 0)
        for setting in cfg.SETTINGS:
            self.assertIn(setting.env, out)


# ---------------------------------------------------------------------------
# profile command
# ---------------------------------------------------------------------------


class ProfileCommandTests(_TempConfig):
    def test_list_empty(self) -> None:
        code, out, _ = self.run_cli("profile", "list")
        self.assertEqual(code, 0)
        self.assertIn("No profiles", out)
        payload = json.loads(self.run_cli("profile", "list", "--json")[1])
        self.assertEqual(payload["profiles"], [])
        self.assertIsNone(payload["default_profile"])

    def test_create_show_use_delete(self) -> None:
        code, out, err = self.run_cli(
            "profile", "create", "work", "--country", "sg", "--mode", "tor",
            "--port", "9050", "--provider", "auto", "--killswitch", "off",
            "--set", "servers=3", "--set", "log-level=debug",
        )
        self.assertEqual(code, 0, err)
        self.assertIn("Created profile work", out)
        self.assertEqual(self.data()["profiles"]["work"], {
            "country": "SG", "mode": "tor", "port": 9050, "provider": "auto",
            "killswitch": False, "servers": 3, "log_level": "debug",
        })
        code, out, _ = self.run_cli("profile", "create", "work", "--port", "9051")
        self.assertIn("Updated profile work", out)
        self.assertEqual(self.data()["profiles"]["work"]["port"], 9051)
        self.assertEqual(self.data()["profiles"]["work"]["mode"], "tor")

        self.assertEqual(self.run_cli("profile", "create", "empty")[0], 0)
        self.assertEqual(self.data()["profiles"]["empty"], {})

        code, out, _ = self.run_cli("profile", "use", "work")
        self.assertEqual(code, 0)
        self.assertEqual(self.data()["default_profile"], "work")
        code, out, _ = self.run_cli("profile", "list")
        self.assertIn("* work", out)
        self.assertIn("  empty", out)
        payload = json.loads(self.run_cli("profile", "list", "--json")[1])
        self.assertEqual(payload["default_profile"], "work")
        self.assertEqual([p["name"] for p in payload["profiles"]], ["empty", "work"])
        self.assertTrue(payload["profiles"][1]["default"])

        code, out, _ = self.run_cli("profile", "show", "work")
        self.assertEqual(code, 0)
        self.assertIn("Profile work (default)", out)
        self.assertIn("port = 9051", out)
        payload = json.loads(self.run_cli("profile", "show", "work", "--json")[1])
        self.assertEqual(payload["settings"]["port"], 9051)
        self.assertEqual(payload["effective"]["port"],
                         {"value": 9051, "source": "profile work"})
        self.assertEqual(payload["effective"]["host"]["source"], "default")

        code, out, _ = self.run_cli("profile", "delete", "work")
        self.assertEqual(code, 0)
        self.assertIn("Cleared default_profile", out)
        data = self.data()
        self.assertNotIn("default_profile", data)
        self.assertEqual(list(data["profiles"]), ["empty"])

    def test_use_none(self) -> None:
        self.run_cli("profile", "create", "a", "--mode", "pool")
        self.run_cli("profile", "use", "a")
        code, out, _ = self.run_cli("profile", "use", "--none")
        self.assertEqual((code, out.strip()), (0, "Cleared default_profile"))
        self.assertNotIn("default_profile", self.data())
        self.assertEqual(self.run_cli("profile", "use", "--none")[0], 0)
        self.assertEqual(self.run_cli("profile", "use")[0], 1)
        self.assertEqual(self.run_cli("profile", "use", "a", "--none")[0], 1)

    def test_errors(self) -> None:
        cases = [
            (("profile", "show", "nope"), "unknown profile"),
            (("profile", "delete", "nope"), "unknown profile"),
            (("profile", "use", "nope"), "unknown profile"),
            (("profile", "create", "bad name"), "invalid profile name"),
            (("profile", "create", "w", "--set", "nokey"), "KEY=VALUE"),
            (("profile", "create", "w", "--set", "bogus=1"), "unknown setting"),
            (("profile", "create", "w", "--set", "port=99999"), "out of range"),
        ]
        for argv, needle in cases:
            code, _out, err = self.run_cli(*argv)
            self.assertEqual(code, 1, argv)
            self.assertIn(needle, err, argv)
        self.assertFalse(self.path.exists())
        code, _out, err = self.run_cli("profile", "create", "w", "--mode", "warp")
        self.assertEqual(code, 2)
        self.assertIn("invalid choice", err)

    def test_env_does_not_leak_into_create(self) -> None:
        with mock.patch.dict(os.environ, {"US_PROXY_COUNTRY": "DE", "US_PROXY_PORT": "1"}):
            self.run_cli("profile", "create", "w", "--mode", "tor")
        self.assertEqual(self.data()["profiles"]["w"], {"mode": "tor"})

    def test_corrupt_file_is_not_overwritten(self) -> None:
        self.write("x = = 1\n")
        for argv in (("profile", "create", "w"), ("profile", "use", "--none"),
                     ("profile", "list")):
            code, _out, err = self.run_cli(*argv)
            self.assertEqual(code, 1, argv)
            self.assertIn("Error", err)
        self.assertEqual(self.path.read_text(), "x = = 1\n")

    def test_stale_default_profile_does_not_block_profile_commands(self) -> None:
        self.write('default_profile = "bad"\n[profiles.bad]\nport = "x"\n')
        code, out, _ = self.run_cli("profile", "list")
        self.assertEqual(code, 0)
        self.assertIn("* bad", out)
        self.assertEqual(self.run_cli("profile", "delete", "bad")[0], 0)
        self.assertEqual(self.data(), {})

    def test_profile_flag_integration(self) -> None:
        self.run_cli("profile", "create", "w", "--port", "7777")
        payload = json.loads(self.run_cli("--profile", "w", "config", "show", "--json")[1])
        self.assertEqual(payload["profile"], "w")
        self.assertEqual(payload["effective"]["port"]["value"], 7777)
        self.run_cli("profile", "use", "w")
        payload = json.loads(self.run_cli("config", "show", "--json")[1])
        self.assertEqual(payload["profile_source"], "default_profile")

    def test_group_without_subcommand_prints_help(self) -> None:
        code, out, _ = self.run_cli("profile")
        self.assertEqual(code, 1)
        self.assertIn("create", out)


# ---------------------------------------------------------------------------
# completion command
# ---------------------------------------------------------------------------


class CompletionTests(_TempConfig):
    def script(self, shell: str, *extra: str) -> str:
        code, out, err = self.run_cli("completion", shell, *extra)
        self.assertEqual(code, 0, err)
        return out

    def test_collect_includes_extensions(self) -> None:
        parser = cli.build_parser()
        cfg.propagate_global_arguments(parser)
        nodes = {node.path: node for node in completion_cmd.collect(parser)}
        root = [name for name, _ in nodes[""].subcommands]
        for name in ("start", "vpn", "config", "profile", "completion"):
            self.assertIn(name, root)
        self.assertIn("profile create", nodes)
        create = {s for o in nodes["profile create"].options for s in o.strings}
        self.assertTrue({"--country", "--killswitch", "--set", "--profile"} <= create)
        self.assertEqual(nodes["completion"].positional_choices, ["bash", "zsh", "fish"])

    def test_scripts_mention_commands_and_choices(self) -> None:
        for shell in completion_cmd.SHELLS:
            text = self.script(shell)
            for word in ("profile", "completion", "vpn", "--log-level", "tor"):
                self.assertIn(word, text, shell)

    def test_custom_prog(self) -> None:
        self.assertIn("complete -o default -F _my_vpn my-vpn", self.script("bash", "--prog", "my-vpn"))
        self.assertIn("#compdef my-vpn", self.script("zsh", "--prog", "my-vpn"))
        self.assertIn("complete -c my-vpn", self.script("fish", "--prog", "my-vpn"))
        code, _out, err = self.run_cli("completion", "bash", "--prog", "a;rm")
        self.assertEqual(code, 1)
        self.assertIn("invalid program name", err)

    def test_works_with_corrupt_config(self) -> None:
        self.write("x = = 1\n")
        self.assertIn("complete", self.script("bash"))

    def test_unsafe_words_are_dropped(self) -> None:
        parser = argparse.ArgumentParser(prog="t")
        parser.add_argument("--opt", choices=["ok", "bad word", "$(x)"])
        node = completion_cmd.collect(parser)[0]
        opt = [o for o in node.options if "--opt" in o.strings][0]
        self.assertEqual(opt.choices, ("ok",))
        self.assertTrue(opt.takes_value)

    def _check(self, shell: str, *flags: str) -> None:
        exe = shutil.which(shell)
        if exe is None:
            self.skipTest(f"{shell} not installed")
        script = Path(self._tmp.name) / f"c.{shell}"
        script.write_text(self.script(shell), encoding="utf-8")
        result = subprocess.run([exe, *flags, str(script)], capture_output=True,
                                text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_bash_syntax(self) -> None:
        self._check("bash", "-n")

    def test_zsh_syntax(self) -> None:
        self._check("zsh", "-n")

    def test_fish_syntax(self) -> None:
        self._check("fish", "--no-execute")

    def _bash_complete(self, *words: str) -> List[str]:
        exe = shutil.which("bash")
        if exe is None:
            self.skipTest("bash not installed")
        script = Path(self._tmp.name) / "c.bash"
        if not script.exists():
            script.write_text(self.script("bash"), encoding="utf-8")
        quoted = " ".join("'" + w.replace("'", "'\\''") + "'" for w in words)
        probe = (
            f"source '{script}'\n"
            f"COMP_WORDS=({quoted}); COMP_CWORD=$((${{#COMP_WORDS[@]}}-1))\n"
            "_us_proxy; printf '%s\\n' \"${COMPREPLY[@]}\"\n"
        )
        result = subprocess.run([exe, "--norc", "--noprofile", "-c", probe],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return [line for line in result.stdout.splitlines() if line]

    def test_bash_completes_behaviour(self) -> None:
        self.assertEqual(self._bash_complete("us-proxy", "prof"), ["profile"])
        self.assertIn("create", self._bash_complete("us-proxy", "profile", ""))
        self.assertEqual(self._bash_complete("us-proxy", "start", "--mode", "t"), ["tor"])
        self.assertEqual(
            self._bash_complete("us-proxy", "--profile", "x", "vpn", "sta"),
            ["start", "status"],
        )
        self.assertIn("--killswitch", self._bash_complete("us-proxy", "profile", "create", "w", "--k"))
        self.assertEqual(self._bash_complete("us-proxy", "completion", "z"), ["zsh"])
        opts = self._bash_complete("us-proxy", "vpn", "start", "--")
        self.assertEqual(len(opts), len(set(opts)))

    def test_zsh_loads_under_compinit(self) -> None:
        exe = shutil.which("zsh")
        if exe is None:
            self.skipTest("zsh not installed")
        script = Path(self._tmp.name) / "c.zsh"
        script.write_text(self.script("zsh"), encoding="utf-8")
        dump = Path(self._tmp.name) / "zcompdump"
        probe = (
            f"autoload -U compinit; compinit -u -d '{dump}'; source '{script}'; "
            "print -r -- ${_comps[us-proxy]}; "
            "_us_proxy_is_sub 'profile' create && print sub-ok; "
            "_us_proxy_optchoices 'start' --mode; print -r -- $reply"
        )
        result = subprocess.run([exe, "-f", "-c", probe], capture_output=True,
                                text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split("\n")[:3],
                         ["_us_proxy", "sub-ok", "auto direct pool tor"])


if __name__ == "__main__":
    unittest.main()


class VpnStopJsonEmbedsStatusTests(unittest.TestCase):
    """``vpn stop --json`` carries the status so the app skips ``vpn status``."""

    STOP_KEYS = {"ok", "stopped", "was_running", "firewall", "stop_reason", "stopped_at", "error"}

    def _run(self, backend) -> Tuple[int, Dict]:
        out = io.StringIO()
        with mock.patch.object(cli.sys, "platform", "darwin"), \
                mock.patch.object(cli, "VpnBackend", return_value=backend), \
                contextlib.redirect_stdout(out):
            code = cli.main(["vpn", "stop", "--json"])
        return code, json.loads(out.getvalue())

    def _backend(self, tmp: str):
        from us_proxy import vpn_backend

        def refuse(commands):  # pragma: no cover - only reached on a regression
            raise AssertionError(f"no privileged command expected: {commands}")

        return vpn_backend.VpnBackend(state_dir=tmp, runner=refuse)

    def test_a_stop_embeds_the_status_and_keeps_every_stop_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = self._backend(tmp)
            backend.write_state({"running": True, "pid": None, "provider": "vpngate"})
            code, data = self._run(backend)

        self.assertEqual(code, 0)
        self.assertTrue(self.STOP_KEYS <= set(data))
        self.assertTrue(data["ok"])
        self.assertTrue(data["stopped"])
        self.assertFalse(data["was_running"])
        self.assertIsNone(data["error"])
        status = data["status"]
        # The same payload ``vpn status --no-egress --json`` prints.
        self.assertTrue(status["ok"])
        self.assertFalse(status["running"])
        self.assertEqual(status["egress"], "DOWN")
        self.assertEqual(status["stop_reason"], data["stop_reason"])
        self.assertEqual(status["country"], "US")

    def test_a_failed_stop_still_embeds_the_status(self):
        from us_proxy import vpn_backend

        with tempfile.TemporaryDirectory() as tmp:
            backend = self._backend(tmp)
            with mock.patch.object(
                backend, "stop", side_effect=vpn_backend.VpnBackendError("prompt cancelled")
            ):
                code, data = self._run(backend)

        self.assertEqual(code, 1)
        self.assertTrue(self.STOP_KEYS <= set(data))
        self.assertFalse(data["ok"])
        self.assertEqual(data["error"], "prompt cancelled")
        self.assertFalse(data["status"]["running"])

    def test_a_status_that_cannot_be_read_is_left_out(self):
        backend = mock.Mock()
        backend.stop.return_value = True
        backend.read_state.return_value = {"stop_reason": "stopped"}
        backend.status.side_effect = RuntimeError("boom")
        code, data = self._run(backend)
        self.assertEqual(code, 0)
        self.assertEqual(set(data), self.STOP_KEYS)


class TestProbeListingsReuseTheDiskCache(unittest.TestCase):
    """``vpn list --probe`` and ``vpn countries --probe`` run as one process each."""

    def _patches(self):
        from us_proxy import latency

        return (
            mock.patch.object(latency, "load_disk_cache", return_value=0),
            mock.patch.object(latency, "save_disk_cache", return_value=True),
            mock.patch.object(latency, "probe_servers", return_value={}),
        )

    def test_live_probe_seeds_from_disk_caps_the_wait_and_saves(self):
        from us_proxy import latency, vpn_backend

        load_p, save_p, probe_p = self._patches()
        with load_p as load, save_p as save, probe_p as probe, \
                mock.patch.object(cli, "fetch_all_servers", return_value=([], {})):
            with contextlib.redirect_stdout(io.StringIO()):
                cli.main(["vpn", "list", "--country", "US", "--probe", "--json"])
        load.assert_called_once_with()
        save.assert_called_once_with()
        kwargs = probe.call_args.kwargs
        self.assertIs(kwargs["cache"], latency.DEFAULT_CACHE)
        self.assertEqual(kwargs["max_wait"], vpn_backend.LIVE_PROBE_MAX_WAIT)

    def test_countries_probe_uses_the_same_path(self):
        from us_proxy import latency

        load_p, save_p, probe_p = self._patches()
        with load_p as load, save_p as save, probe_p as probe, \
                mock.patch.object(cli, "fetch_all_servers", return_value=([], {})), \
                mock.patch.object(cli, "list_all_countries", return_value=([], {})):
            with contextlib.redirect_stdout(io.StringIO()):
                cli.main(["vpn", "countries", "--probe", "--json"])
        load.assert_called_once_with()
        save.assert_called_once_with()
        self.assertIs(probe.call_args.kwargs["cache"], latency.DEFAULT_CACHE)
        self.assertIsNone(probe.call_args.kwargs["max_per_provider"])

    def test_a_patched_prober_stays_off_disk(self):
        from us_proxy import latency

        load_p, save_p, probe_p = self._patches()
        with load_p as load, save_p as save, probe_p as probe, \
                mock.patch.object(latency, "probe_server_latency"), \
                mock.patch.object(cli, "fetch_all_servers", return_value=([], {})):
            with contextlib.redirect_stdout(io.StringIO()):
                cli.main(["vpn", "list", "--country", "US", "--probe", "--json"])
        load.assert_not_called()
        save.assert_not_called()
        self.assertNotIn("cache", probe.call_args.kwargs)
        self.assertNotIn("max_wait", probe.call_args.kwargs)
