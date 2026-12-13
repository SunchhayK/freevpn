"""Split-routing, live proxy stats and geo consensus commands.

``route check`` explains how each destination would be routed by a rules file
(``direct`` / ``proxy`` / ``block`` and the rule that matched), ``route pac``
renders the same rules as a PAC script, ``proxy-stats`` reads the counters of a
running local proxy and ``geo-check`` majority-votes the egress country across
several geolocation providers.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .. import geo, routing, server

__all__ = ["register", "parse_target"]

_SCHEME_PORTS = {"http": 80, "ws": 80, "https": 443, "wss": 443, "ftp": 21}


def _error(message: str, code: int = 1) -> int:
    print(f"Error: {message}", file=sys.stderr)
    return code


def parse_target(text: str, default_port: int = 443) -> Tuple[str, int]:
    """``host``, ``host:port``, ``[v6]:port`` or a URL -> ``(host, port)``."""
    value = (text or "").strip()
    if "://" in value:
        parsed = urllib.parse.urlsplit(value)
        if not parsed.hostname:
            raise ValueError(f"no host in {text!r}")
        try:
            port = parsed.port
        except ValueError:
            raise ValueError(f"invalid port in {text!r}") from None
        return parsed.hostname, port or _SCHEME_PORTS.get(parsed.scheme.lower(), default_port)
    host, port = server._split_host_port(value, default_port)  # noqa: SLF001
    if not host:
        raise ValueError(f"empty target {text!r}")
    if ":" in host and server._ip(host) is None:  # noqa: SLF001 - "name:junk"
        raise ValueError(f"invalid port in {text!r}")
    if not 0 < port <= 65535:
        raise ValueError(f"port out of range in {text!r}")
    return host, port


def _load(args: argparse.Namespace) -> routing.RuleSet:
    return routing.load_rules(args.rules, builtin=not args.no_builtin)


# ---------------------------------------------------------------------------
# route check / route pac
# ---------------------------------------------------------------------------


def _cmd_route_check(args: argparse.Namespace) -> int:
    try:
        ruleset = _load(args)
    except routing.RulesError as exc:
        return _error(str(exc), 2)
    targets: List[Tuple[str, int]] = []
    for text in args.targets:
        try:
            targets.append(parse_target(text, args.default_port))
        except ValueError as exc:
            return _error(str(exc), 2)
    results = routing.explain(ruleset, targets)
    if args.json:
        payload = {"rules": ruleset.to_dict(), "results": results}
        print(json.dumps(payload, indent=2))
        return 0
    source = ruleset.source or "built-in rules only"
    print(f"Rules   : {source} ({len(ruleset)} rule(s), default {ruleset.default})")
    width = max((len(server._format_host_port(r["host"], r["port"])) for r in results), default=0)  # noqa: SLF001
    for row in results:
        target = server._format_host_port(row["host"], row["port"])  # noqa: SLF001
        print(f"  {target:<{width}}  {row['action']:<6}  {row['reason']}")
    return 0


def _cmd_route_pac(args: argparse.Namespace) -> int:
    try:
        ruleset = _load(args)
    except routing.RulesError as exc:
        return _error(str(exc), 2)
    if not 0 < args.port <= 65535:
        return _error(f"port out of range: {args.port}", 2)
    pac = ruleset.to_pac(args.host, args.port)
    if not args.output or args.output == "-":
        sys.stdout.write(pac)
        return 0
    target = Path(args.output).expanduser()
    try:
        if target.parent and not target.parent.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(pac, encoding="utf-8")
    except OSError as exc:
        return _error(f"cannot write {target}: {exc}")
    print(f"Wrote PAC for {server._format_host_port(args.host, args.port)} to {target}")  # noqa: SLF001
    return 0


# ---------------------------------------------------------------------------
# proxy-stats
# ---------------------------------------------------------------------------


def _human_bytes(count: Any) -> str:
    try:
        value = float(count)
    except (TypeError, ValueError):
        return "?"
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(value) < 1024 or unit == "GiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TiB"  # pragma: no cover - loop always returns


def _human_duration(seconds: Any) -> str:
    try:
        total = int(float(seconds))
    except (TypeError, ValueError):
        return "?"
    hours, rest = divmod(max(0, total), 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h{minutes:02d}m{secs:02d}s"
    if minutes:
        return f"{minutes}m{secs:02d}s"
    return f"{secs}s"


def _counts(mapping: Any) -> str:
    if not isinstance(mapping, dict) or not mapping:
        return "-"
    return ", ".join(f"{key} {value}" for key, value in mapping.items())


def format_stats(data: Dict[str, Any], limit: int = 10) -> str:
    listen = data.get("listen") or {}
    connections = data.get("connections") or {}
    traffic = data.get("bytes") or {}
    rules = data.get("rules") or {}
    lines = [
        f"Proxy       : {server._format_host_port(str(listen.get('host', '?')), int(listen.get('port') or 0))}"  # noqa: SLF001
        f"  mode {data.get('mode', '?')}  country {data.get('country', '?')}",
        f"Uptime      : {_human_duration(data.get('uptime'))}",
        f"Connections : {connections.get('active', 0)} active, {connections.get('total', 0)} total",
        f"Traffic     : up {_human_bytes(traffic.get('up', 0))}, down {_human_bytes(traffic.get('down', 0))}",
        f"Requests    : {_counts(data.get('requests'))}",
        f"Routes      : {_counts(data.get('routes'))}",
        f"Problems    : {data.get('failovers', 0)} failovers, {data.get('errors', 0)} errors, "
        f"{data.get('auth_failures', 0)} auth failures",
    ]
    if data.get("socks_port"):
        lines.append(f"SOCKS5 port : {data['socks_port']}")
    lines.append(f"Auth        : {'on' if data.get('auth') else 'off'}")
    if rules:
        lines.append(
            f"Rules       : {rules.get('source') or 'built-in'} "
            f"({rules.get('count', 0)} rule(s), default {rules.get('default', 'proxy')})"
        )
    pool = data.get("pool")
    if isinstance(pool, dict):
        lines.append(f"Pool        : {pool.get('size', 0)} live proxies")
    tor = data.get("tor")
    if isinstance(tor, dict):
        lines.append(
            f"Tor         : {'running' if tor.get('running') else 'stopped'} "
            f"(SOCKS {tor.get('socks_port')})"
        )
    upstreams = data.get("upstreams")
    if isinstance(upstreams, dict) and upstreams:
        ranked = sorted(
            upstreams.items(),
            key=lambda item: -(int(item[1].get("success", 0)) + int(item[1].get("failure", 0))),
        )
        lines.append("Upstreams   :")
        for name, entry in ranked[:limit]:
            line = f"  {name:<28} ok {entry.get('success', 0):<5} fail {entry.get('failure', 0):<5}"
            if entry.get("last_error"):
                line += f" last error: {entry['last_error']}"
            lines.append(line.rstrip())
        if len(ranked) > limit:
            lines.append(f"  ... {len(ranked) - limit} more")
    return "\n".join(lines)


def _cmd_proxy_stats(args: argparse.Namespace) -> int:
    try:
        data = server.fetch_stats(args.host, args.port, timeout=args.timeout)
    except Exception as exc:  # noqa: BLE001 - any failure means "not reachable"
        return _error(
            f"cannot read stats from {server._format_host_port(args.host, args.port)}: {exc}. "  # noqa: SLF001
            "Is the proxy running ('us-proxy start')?"
        )
    if args.json:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        print(format_stats(data))
    return 0


# ---------------------------------------------------------------------------
# geo-check
# ---------------------------------------------------------------------------


def format_consensus(result: "geo.GeoConsensus", expected: Optional[str] = None) -> str:
    asn = " ".join(part for part in (result.asn, result.as_org) if part) or "-"
    lines = [
        f"IP          : {result.ip}",
        f"Country     : {result.country_code} ({result.country})",
        f"ASN         : {asn}",
        f"Agreement   : {result.votes}/{result.answered} answered "
        f"({result.agreement:.0%}), {result.queried} queried, "
        f"{'confident' if result.confident else 'NOT confident'}",
    ]
    if result.isp:
        lines.append(f"ISP         : {result.isp}")
    if expected:
        verdict = "match" if result.is_country(expected) else "MISMATCH"
        lines.append(f"Expected    : {expected} -> {verdict}")
    lines.append("Providers   :")
    for name, entry in result.sources.items():
        if entry.get("ok"):
            lines.append(f"  {name:<18} {entry.get('country_code', '?'):<4} {entry.get('ip', '')}")
        else:
            lines.append(f"  {name:<18} error: {entry.get('error')}")
    return "\n".join(lines)


def _cmd_geo_check(args: argparse.Namespace) -> int:
    expected: Optional[str] = None
    if args.expect_country:
        try:
            expected = geo.normalize_country(args.expect_country)
        except ValueError as exc:
            return _error(str(exc), 2)
    try:
        result = geo.get_geo_consensus(
            ip=args.ip or None,
            proxy=args.proxy or None,
            timeout=args.timeout,
            use_cache=False,
        )
    except geo.GeoLookupError as exc:
        return _error(str(exc))
    matched = result.is_country(expected) if expected else None
    if args.json:
        payload = result.to_dict()
        if expected:
            payload["expected"] = expected
            payload["match"] = matched
        print(json.dumps(payload, indent=2))
    else:
        print(format_consensus(result, expected))
    return 1 if matched is False else 0


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------


def _rules_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--rules", metavar="FILE", help="split-routing rules file")
    parser.add_argument(
        "--no-builtin",
        action="store_true",
        help="skip the built-in private/loopback bypass rules",
    )


def register(subparsers: "argparse._SubParsersAction") -> None:
    route = subparsers.add_parser(
        "route",
        help="explain split-tunnel routing or render it as a PAC file",
        description=(
            "Inspect split-routing rules: 'check' shows the action and matching "
            "rule for each destination, 'pac' renders the rules as a PAC script."
        ),
    )
    sub = route.add_subparsers(dest="route_command", metavar="<subcommand>")

    check = sub.add_parser("check", help="show how each destination is routed")
    check.add_argument(
        "targets", nargs="+", metavar="HOST[:PORT]", help="host, host:port, [v6]:port or URL"
    )
    _rules_arguments(check)
    check.add_argument(
        "--default-port", type=int, default=443, help="port for targets without one (default 443)"
    )
    check.add_argument("--json", action="store_true", help="print JSON")
    check.set_defaults(func=_cmd_route_check)

    pac = sub.add_parser("pac", help="write a PAC script for the rules")
    _rules_arguments(pac)
    pac.add_argument(
        "--host", default=server.DEFAULT_HOST, help="proxy host in the PAC (default 127.0.0.1)"
    )
    pac.add_argument(
        "--port", type=int, default=server.DEFAULT_PORT, help="proxy port in the PAC (default 8080)"
    )
    pac.add_argument("--output", "-o", metavar="FILE", help="write to FILE instead of stdout")
    pac.set_defaults(func=_cmd_route_pac)

    stats = subparsers.add_parser(
        "proxy-stats", help="show live counters from the running local proxy"
    )
    stats.add_argument("--host", default=server.DEFAULT_HOST, help="proxy host (default 127.0.0.1)")
    stats.add_argument(
        "--port", type=int, default=server.DEFAULT_PORT, help="proxy port (default 8080)"
    )
    stats.add_argument("--timeout", type=float, default=2.0, help="request timeout in seconds")
    stats.add_argument("--json", action="store_true", help="print the raw JSON")
    stats.set_defaults(func=_cmd_proxy_stats)

    geo_check = subparsers.add_parser(
        "geo-check", help="majority-vote the egress country across geo providers"
    )
    geo_check.add_argument("--ip", help="look up this address instead of the egress IP")
    geo_check.add_argument(
        "--country",
        dest="expect_country",
        metavar="CC",
        help="expected country; exit 1 when the consensus differs",
    )
    geo_check.add_argument("--proxy", help="query through http://host:port or socks5h://host:port")
    geo_check.add_argument(
        "--timeout", type=float, default=geo.DEFAULT_TIMEOUT, help="per-provider timeout"
    )
    geo_check.add_argument("--json", action="store_true", help="print JSON")
    geo_check.set_defaults(func=_cmd_geo_check)

