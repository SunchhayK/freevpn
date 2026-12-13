"""Tests for the CLI command and web route extension registries."""

from __future__ import annotations

import unittest

from us_proxy import cli, commands, web_routes


class CommandRegistryTests(unittest.TestCase):
    def test_extension_modules_skip_private(self) -> None:
        for name in commands.extension_modules():
            self.assertFalse(name.startswith("_"))

    def test_build_parser_still_has_builtin_commands(self) -> None:
        parser = cli.build_parser()
        parsed = parser.parse_args(["status"])
        self.assertEqual(parsed.command, "status")


class WebRouteRegistryTests(unittest.TestCase):
    def test_routes_are_api_paths(self) -> None:
        get_routes, post_routes = web_routes.load_routes(refresh=True)
        for path in list(get_routes) + list(post_routes):
            self.assertTrue(path.startswith("/api/"), path)


if __name__ == "__main__":
    unittest.main()
