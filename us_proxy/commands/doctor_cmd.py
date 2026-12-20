"""``us-proxy doctor``, ``leaktest`` and ``metrics``: local observability commands.

``doctor`` runs the environment checks in :mod:`us_proxy.diagnostics`,
``leaktest`` the IP/IPv6/DNS/WebRTC checks in :mod:`us_proxy.leaktest`, and
``metrics`` prints this process's metrics from :mod:`us_proxy.metrics`.

``doctor --json`` is read by the macOS Diagnostics tab, so it prints the
``{"ok", "checks": [...]}`` report and exits ``0`` even when a check fails:
failing rows are data for the app, not a CLI error. ``--strict`` makes both
``doctor`` and ``leaktest`` exit ``1`` on a warning and ``2`` on a failure,
for scripts and CI.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any, Dict

from .. import diagnostics, json_contract, leaktest, metrics

__all__ = ["register"]


def _print_json(payload: Dict[str, Any]) -> None:
    # Through the --json contract: inside ``doctor --json`` the report is the
    # one object on stdout; ``metrics --format json`` prints it plainly.
    json_contract.emit(payload, indent=2)


def _finish(report: Dict[str, Any], strict: bool) -> int:
    return diagnostics.exit_code(report) if strict else 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = diagnostics.run_host_diagnostics(offline=bool(args.offline))
    if args.json:
        _print_json(report)
    else:
        title = "us-proxy doctor (offline)" if args.offline else "us-proxy doctor"
        print(diagnostics.format_report(report, title=title))
    return _finish(report, bool(args.strict))


def _cmd_leaktest(args: argparse.Namespace) -> int:
    try:
        ctx = leaktest.resolve_context(proxy=args.proxy or None, country=args.country or None)
    except ValueError as exc:
        if args.json:
            _print_json({"ok": False, "error": str(exc)})
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 2
    report = leaktest.run_leaktest(ctx)
    report["context"] = {"country": ctx.country, "mode": ctx.mode, "proxy": ctx.proxy or ""}
    if args.json:
        _print_json(report)
    else:
        via = f" via {ctx.proxy}" if ctx.proxy else ""
        title = f"us-proxy leaktest ({ctx.mode}{via}, expecting {ctx.country})"
        print(diagnostics.format_report(report, title=title))
    return _finish(report, bool(args.strict))


def _cmd_metrics(args: argparse.Namespace) -> int:
    registry = metrics.process_metrics()
    if args.format == "json":
        _print_json({"ok": True, "metrics": metrics.snapshot(registry, metrics.REGISTRY)})
    else:
        sys.stdout.write(registry.expose() + metrics.REGISTRY.expose())
    return 0


def register(subparsers: "argparse._SubParsersAction") -> None:
    doctor = subparsers.add_parser(
        "doctor",
        help="check this machine's setup (binaries, proxy, DNS, HTTPS, clock, VPN)",
        description=(
            "Run environment health checks. Exits 0 unless --strict is given, "
            "so --json output can be read even when checks fail."
        ),
    )
    doctor.add_argument("--json", action="store_true", help="output machine-readable JSON")
    doctor.add_argument(
        "--offline", action="store_true", help="skip checks that need the internet (DNS, HTTPS, IPv6, clock)"
    )
    doctor.add_argument(
        "--strict", action="store_true", help="exit 1 on a warning and 2 on a failure"
    )
    doctor.set_defaults(func=_cmd_doctor)

    leak = subparsers.add_parser(
        "leaktest",
        help="test for IP, IPv6, DNS and WebRTC leaks",
        description="Check that traffic, DNS and WebRTC leave through the expected country.",
    )
    leak.add_argument(
        "--country", "-c", default=None, help="expected egress country (default: the active tunnel's or US)"
    )
    leak.add_argument("--proxy", default=None, help="test through this proxy URL, e.g. http://127.0.0.1:8080")
    leak.add_argument("--json", action="store_true", help="output machine-readable JSON")
    leak.add_argument(
        "--strict", action="store_true", help="exit 1 on a warning and 2 on a failure"
    )
    leak.set_defaults(func=_cmd_leaktest)

    met = subparsers.add_parser(
        "metrics",
        help="print process metrics (Prometheus text or JSON)",
        description="Print this process's metrics snapshot.",
    )
    met.add_argument(
        "--format", choices=("prometheus", "json"), default="prometheus", help="output format (default: %(default)s)"
    )
    met.set_defaults(func=_cmd_metrics)
