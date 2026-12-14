"""Rule-based split routing for the local proxy, plus PAC file generation.

A rules file is plain text, one rule per line, first match wins::

    # action   pattern [pattern ...]
    direct     .lan  192.168.0.0/16  localhost
    block      ads.example.com  *.doubleclick.net
    proxy      =api.example.com
    direct     port:22  port:6000-6010
    default    proxy

Actions are ``proxy`` (send through the selected upstream), ``direct``
(connect from this machine, skipping the egress) and ``block`` (refuse).
Patterns are inferred from their shape, or can be spelled with an explicit
prefix:

==========================  =====================================================
``example.com``             domain suffix: ``example.com`` and any subdomain
``.example.com``            same as above (``suffix:example.com`` also works)
``=example.com``            exact domain only (``exact:example.com`` also works)
``*.example.com``           wildcard (``*`` and ``?``), case-insensitive
``10.0.0.0/8`` / ``::1``    CIDR or a single IP (``cidr:`` / ``ip:`` prefixes)
``port:22``                 destination port, or a range like ``port:8000-8100``
==========================  =====================================================

CIDR rules only match destinations given as IP literals; host names are never
resolved locally, since a local DNS lookup would leak the destination.

Built-in bypass rules (loopback, RFC 1918 and link-local ranges, ``localhost``
and ``.local``) are checked after the user's rules and before ``default``, so
a user rule can still override them.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

__all__ = [
    "ACTIONS",
    "BUILTIN_BYPASS",
    "Decision",
    "Rule",
    "RuleSet",
    "RulesError",
    "explain",
    "load_rules",
    "parse_rule",
]

ACTIONS = ("proxy", "direct", "block")
KINDS = ("exact", "suffix", "wildcard", "cidr", "port")

BUILTIN_BYPASS: Tuple[str, ...] = (
    "localhost",
    "local",
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
    "fe80::/10",
)

_PREFIXES = {
    "exact": "exact",
    "domain": "exact",
    "suffix": "suffix",
    "wildcard": "wildcard",
    "cidr": "cidr",
    "ip": "cidr",
    "port": "port",
}
_HOST_TOKEN = re.compile(r"^[a-z0-9_*?.\-:]+$")


class RulesError(ValueError):
    """Raised for an invalid rule or rules file; ``line`` is 1-based or 0."""

    def __init__(self, message: str, line: int = 0, source: str = "") -> None:
        where = f"{source}:{line}: " if source and line else (f"line {line}: " if line else "")
        super().__init__(where + message)
        self.message = message
        self.line = line


def _normalize_host(host: str) -> str:
    text = (host or "").strip().lower().rstrip(".")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return text


def _ip_or_none(host: str) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return mapped or address


@dataclass(frozen=True)
class Rule:
    action: str
    kind: str
    value: str
    line: int = 0
    builtin: bool = False
    _network: Any = field(default=None, compare=False, repr=False)
    _ports: Tuple[int, int] = field(default=(0, 0), compare=False, repr=False)

    @property
    def pattern(self) -> str:
        if self.kind == "exact":
            return "=" + self.value
        if self.kind == "suffix":
            return "." + self.value
        if self.kind == "port":
            low, high = self._ports
            return f"port:{low}" if low == high else f"port:{low}-{high}"
        return self.value

    def matches(self, host: str, port: int, address: Any = None) -> bool:
        """``host`` must already be normalised; ``address`` is its IP or None."""
        if self.kind == "port":
            low, high = self._ports
            return low <= int(port) <= high
        if self.kind == "cidr":
            network = self._network
            return address is not None and address.version == network.version and address in network
        if self.kind == "exact":
            return host == self.value
        if self.kind == "suffix":
            # A domain suffix never matches an IP literal ("1.1" vs "1.1.1.1").
            return address is None and (host == self.value or host.endswith("." + self.value))
        return fnmatch.fnmatchcase(host, self.value)

    def describe(self) -> str:
        origin = "built-in" if self.builtin else (f"line {self.line}" if self.line else "rule")
        return f"{self.action} {self.pattern} ({origin})"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "kind": self.kind,
            "pattern": self.pattern,
            "line": self.line,
            "builtin": self.builtin,
        }


def parse_rule(action: str, token: str, line: int = 0, builtin: bool = False) -> Rule:
    """Build one :class:`Rule` from an action and a pattern token."""
    action = (action or "").strip().lower()
    if action not in ACTIONS:
        raise RulesError(
            f"unknown action {action!r}; expected one of {', '.join(ACTIONS)}", line
        )
    text = (token or "").strip()
    if not text:
        raise RulesError("empty pattern", line)

    kind = ""
    prefix, separator, rest = text.partition(":")
    if separator and prefix.lower() in _PREFIXES and not _ip_or_none(text):
        kind, text = _PREFIXES[prefix.lower()], rest.strip()
        if not text:
            raise RulesError(f"empty pattern after {prefix}:", line)
    elif text.startswith("="):
        kind, text = "exact", text[1:]

    if not kind:
        if "/" in text or _ip_or_none(_normalize_host(text)) is not None:
            kind = "cidr"
        elif "*" in text or "?" in text:
            kind = "wildcard"
        else:
            kind = "suffix"

    if kind == "port":
        low_text, dash, high_text = text.partition("-")
        try:
            low = int(low_text)
            high = int(high_text) if dash else low
        except ValueError:
            raise RulesError(f"invalid port {text!r}", line) from None
        if not (0 < low <= high <= 65535):
            raise RulesError(f"port out of range: {text!r}", line)
        return Rule(action, kind, f"{low}-{high}", line, builtin, _ports=(low, high))

    if kind == "cidr":
        try:
            network = ipaddress.ip_network(_normalize_host(text), strict=False)
        except ValueError:
            raise RulesError(f"invalid IP or CIDR {text!r}", line) from None
        mapped = getattr(network.network_address, "ipv4_mapped", None)
        if mapped is not None and network.prefixlen >= 96:
            # ``decide`` unwraps IPv4-mapped destinations to IPv4, so a rule
            # written as ::ffff:a.b.c.d must be stored as IPv4 to ever match.
            network = ipaddress.ip_network(f"{mapped}/{network.prefixlen - 96}")
        return Rule(action, kind, str(network), line, builtin, _network=network)

    value = _normalize_host(text)
    if kind == "suffix":
        value = value.lstrip(".")
    if not value or not _HOST_TOKEN.match(value):
        raise RulesError(f"invalid host pattern {token!r}", line)
    if kind in {"exact", "suffix"} and ("*" in value or "?" in value):
        raise RulesError(f"wildcards are not allowed in {kind} pattern {token!r}", line)
    return Rule(action, kind, value, line, builtin)


@dataclass(frozen=True)
class Decision:
    action: str
    rule: Optional[Rule] = None

    @property
    def reason(self) -> str:
        return self.rule.describe() if self.rule is not None else "default"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "rule": self.rule.to_dict() if self.rule is not None else None,
            "reason": self.reason,
        }


class RuleSet:
    """Ordered rules, the built-in bypass list, and a default action."""

    def __init__(
        self,
        rules: Iterable[Rule] = (),
        default: str = "proxy",
        builtin: bool = True,
        source: Optional[str] = None,
    ) -> None:
        default = (default or "proxy").strip().lower()
        if default not in ACTIONS:
            raise RulesError(f"unknown default action {default!r}")
        self.rules: List[Rule] = list(rules)
        self.default = default
        self.builtin = bool(builtin)
        self.source = source
        self.builtin_rules: List[Rule] = (
            [parse_rule("direct", token, builtin=True) for token in BUILTIN_BYPASS]
            if self.builtin
            else []
        )

    # -- construction -----------------------------------------------------

    @classmethod
    def parse(
        cls, text: str, builtin: bool = True, source: Optional[str] = None
    ) -> "RuleSet":
        rules: List[Rule] = []
        default = "proxy"
        for number, raw in enumerate(text.splitlines(), start=1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            words = line.replace(",", " ").split()
            head = words[0].lower()
            try:
                if head == "default":
                    if len(words) != 2 or words[1].lower() not in ACTIONS:
                        raise RulesError(
                            "expected 'default proxy|direct|block'", number
                        )
                    default = words[1].lower()
                    continue
                if len(words) < 2:
                    raise RulesError(f"rule needs a pattern: {line!r}", number)
                for token in words[1:]:
                    rules.append(parse_rule(head, token, line=number))
            except RulesError as exc:
                raise RulesError(exc.message, exc.line, source or "") from None
        return cls(rules, default=default, builtin=builtin, source=source)

    @classmethod
    def from_file(cls, path: Union[str, Path], builtin: bool = True) -> "RuleSet":
        target = Path(path).expanduser()
        try:
            text = target.read_text(encoding="utf-8")
        except OSError as exc:
            raise RulesError(f"cannot read rules file {target}: {exc}") from exc
        return cls.parse(text, builtin=builtin, source=str(target))

    # -- matching ---------------------------------------------------------

    def __len__(self) -> int:
        return len(self.rules)

    def all_rules(self) -> List[Rule]:
        return self.rules + self.builtin_rules

    def decide(self, host: str, port: int) -> Decision:
        normalized = _normalize_host(host)
        address = _ip_or_none(normalized)
        for rule in self.all_rules():
            if rule.matches(normalized, port, address):
                return Decision(rule.action, rule)
        return Decision(self.default, None)

    def action(self, host: str, port: int) -> str:
        return self.decide(host, port).action

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "default": self.default,
            "builtin_bypass": self.builtin,
            "rules": [rule.to_dict() for rule in self.rules],
        }

    # -- PAC --------------------------------------------------------------

    def to_pac(self, proxy_host: str, proxy_port: int, comments: bool = True) -> str:
        """Render a PAC file mirroring these rules.

        ``block`` destinations are sent to the proxy too, which refuses them
        with a 403, so a PAC client and a direct proxy client see the same
        outcome.  The PAC never falls back to ``DIRECT`` for proxied traffic.
        ``comments=False`` drops the per-rule ``describe()`` comments (rule
        origin and line numbers) for copies handed to remote clients.
        """
        authority = (
            f"[{proxy_host}]:{proxy_port}"
            if ":" in proxy_host and not proxy_host.startswith("[")
            else f"{proxy_host}:{proxy_port}"
        )
        proxy = f"PROXY {authority}"
        returns = {"proxy": proxy, "block": proxy, "direct": "DIRECT"}
        lines = [
            "// Generated by us-proxy. First matching rule wins.",
            "function FindProxyForURL(url, host) {",
            "  host = host.toLowerCase();",
            "  if (host.charAt(0) === '[') host = host.substring(1, host.length - 1);",
            "  var m = url.match(/^([a-z0-9+.-]+):\\/\\/(?:[^@\\/]*@)?(\\[[^\\]]*\\]|[^:\\/?#]*)(?::(\\d+))?/i);",
            "  var scheme = m ? m[1].toLowerCase() : '';",
            "  var port = (m && m[3]) ? parseInt(m[3], 10) :",
            "    ((scheme === 'https' || scheme === 'wss') ? 443 : (scheme === 'ftp' ? 21 : 80));",
            "  var v4 = /^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host);",
            "  function ip4(h) { var p = h.split('.'); return ((+p[0] << 24) >>> 0) + (+p[1] << 16) + (+p[2] << 8) + (+p[3]); }",
            "  function in4(net, bits) { if (!v4) return false; var mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0; return ((ip4(host) & mask) >>> 0) === ((ip4(net) & mask) >>> 0); }",
            "  function suffix(d) { return host === d || host.substring(host.length - d.length - 1) === '.' + d; }",
        ]
        for rule in self.all_rules():
            condition = _pac_condition(rule)
            if condition is None:
                if comments:
                    lines.append(f"  // skipped (not expressible in PAC): {rule.describe()}")
                continue
            line = f"  if ({condition}) return {json.dumps(returns[rule.action])};"
            lines.append(f"{line} // {rule.describe()}" if comments else line)
        lines.append(f"  return {json.dumps(returns[self.default])};")
        lines.append("}")
        return "\n".join(lines) + "\n"


def _pac_condition(rule: Rule) -> Optional[str]:
    if rule.kind == "port":
        low, high = rule._ports
        return f"port === {low}" if low == high else f"(port >= {low} && port <= {high})"
    if rule.kind == "exact":
        return f"host === {json.dumps(rule.value)}"
    if rule.kind == "suffix":
        return f"(!v4 && suffix({json.dumps(rule.value)}))"
    if rule.kind == "wildcard":
        return f"shExpMatch(host, {json.dumps(rule.value)})"
    network = rule._network
    if network.version == 4:
        return f"in4({json.dumps(str(network.network_address))}, {network.prefixlen})"
    if network.prefixlen == 128:
        return f"host === {json.dumps(str(network.network_address))}"
    return None


def load_rules(
    path: Optional[Union[str, Path]] = None, builtin: bool = True
) -> RuleSet:
    """Return the rules from ``path``, or just the built-ins when ``None``."""
    if path:
        return RuleSet.from_file(path, builtin=builtin)
    return RuleSet(builtin=builtin)


def explain(ruleset: RuleSet, targets: Sequence[Tuple[str, int]]) -> List[Dict[str, Any]]:
    """Decision for each ``(host, port)``, as JSON-friendly dicts."""
    return [
        {"host": host, "port": port, **ruleset.decide(host, port).to_dict()}
        for host, port in targets
    ]
