"""Single source of truth for OpenVPN profile sanitisation.

Provider-supplied ``.ovpn`` text (VPNGate CSV rows, riseup/coopvpn/vpnbook
downloads, mirrors) is untrusted input that ends up as the ``--config`` of an
OpenVPN process running as root, on macOS (``vpn_backend``, the root helper)
and inside the Linux gateway container.  Every one of those paths must apply
the *same* filter, so the filter lives here and nowhere else:

* ``vpn_backend`` and ``linux_gateway`` import it directly.
* ``privileged_helper.render_helper_script`` embeds this file's source text
  verbatim into the standalone root helper, which cannot import the package.

Constraints that follow from the embedding: standard library only, no
relative imports, no ``from __future__`` line (it would land mid-script), and
Python 3.9 syntax (the helper runs under macOS ``/usr/bin/python3 -I``).
"""

import re
from typing import List, Optional

#: Inline blocks every usable OpenVPN profile must carry.
REQUIRED_INLINE_BLOCKS = ("ca", "cert", "key")
#: Optional inline crypto blocks preserved when present and identical across merged remotes.
OPTIONAL_INLINE_BLOCKS = ("tls-auth", "tls-crypt", "tls-crypt-v2")
ALL_INLINE_BLOCKS = REQUIRED_INLINE_BLOCKS + OPTIONAL_INLINE_BLOCKS
ALLOWED_INLINE_BLOCKS = frozenset(ALL_INLINE_BLOCKS)

#: Dangerous or runtime-managed OpenVPN directives stripped from untrusted configs.
#: Anything that runs a program, loads a shared object, names a file root
#: would read or write, or that the launcher itself manages.
DANGEROUS_OVPN_DIRECTIVES = frozenset(
    {
        "script-security",
        "up",
        "down",
        "route-up",
        "route-pre-down",
        "ipchange",
        "client-connect",
        "client-disconnect",
        "learn-address",
        "auth-user-pass-verify",
        "tls-verify",
        "plugin",
        "setenv",
        "setenv-safe",
        "management",
        "management-client",
        "daemon",
        "log",
        "log-append",
        "writepid",
        "status",
        "cd",
        "chroot",
        "user",
        "group",
        "dhcp-option",
        "dns",
        "auth-user-pass",
        "config",
        "ca",
        "cert",
        "key",
        "tls-auth",
        "tls-crypt",
        "tls-crypt-v2",
        "pkcs12",
        "dh",
        "crl-verify",
        "secret",
        "askpass",
        "http-proxy-user-pass",
        "ifconfig-pool-persist",
        "client-config-dir",
        "tmp-dir",
        # Load code: OpenSSL engines/providers and PKCS#11 modules are shared
        # libraries named by path.
        "engine",
        "providers",
        "pkcs11-providers",
        "pkcs11-id",
        "pkcs11-id-management",
        # Run commands or read/write files as root.
        "iproute",
        "tls-crypt-v2-verify",
        "client-crresponse",
        "tls-export-cert",
        "replay-persist",
        "genkey",
        "extra-certs",
        "capath",
        "auth-gen-token-secret",
        "management-client-user",
        "management-client-group",
        "management-hold",
        "management-query-passwords",
        "management-external-key",
        "management-external-cert",
        "management-up-down",
        "management-client-auth",
        "management-client-pf",
        "management-forget-disconnect",
        "management-signal",
        "management-log-cache",
        "setcon",
        "inetd",
        # Would let an unknown option smuggle its line past this filter.
        "ignore-unknown-option",
    }
)
#: ``http-proxy``/``socks-proxy`` take an optional third argument naming a
#: credentials file that OpenVPN reads as root and sends to the proxy.
PROXY_DIRECTIVES = frozenset({"http-proxy", "socks-proxy"})
#: OpenVPN reads its config with fgets() into a 256-byte buffer, so a longer
#: line is split and its tail is parsed as a new directive. Such lines are
#: refused rather than trusted to be harmless.  The cap is on UTF-8 *bytes*,
#: which is what the buffer counts: a line of 150 multi-byte code points is
#: still over 256 bytes to OpenVPN.
MAX_OVPN_LINE = 240
#: Client-side guards against what an untrusted relay pushes, written into
#: every profile the macOS launcher builds and re-asserted by the root helper
#: (so a profile edited on disk cannot drop them).  ``route-nopull`` refuses
#: every pushed route and ``dhcp-option``; the local ``redirect-gateway def1``
#: still sends everything through the tunnel (OpenVPN installs the ``0/1`` and
#: ``128/1`` halves the kill switch keys on).  The ``pull-filter`` lines cover
#: what ``route-nopull`` leaves: pushed IPv6 set-up, ``setenv`` and
#: ``block-outside-dns``.  ``pull-filter`` applies the first matching filter,
#: so these must precede any other ``pull-filter`` line in the profile.
HARDENING_DIRECTIVES = (
    "route-nopull",
    "redirect-gateway def1",
    'pull-filter ignore "dhcp-option"',
    'pull-filter ignore "route-ipv6"',
    'pull-filter ignore "ifconfig-ipv6"',
    'pull-filter ignore "tun-ipv6"',
    'pull-filter ignore "setenv"',
    'pull-filter ignore "block-outside-dns"',
)
_DIRECTIVE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
_TAG_FORBIDDEN = (chr(34), chr(39), chr(92))  # double quote, single quote, backslash


def extract_inline_block(config: str, tag: str) -> str:
    """Return the ``<tag>...</tag>`` block of a decoded OpenVPN profile ('' if absent).

    VPNGate's decoded profiles use CRLF line endings, so the input is
    normalised to bare LF before matching: the pattern anchors ``<tag>`` to a
    line end, and a stray carriage return would otherwise defeat every match.
    The returned block keeps LF endings and carries no trailing newline.
    """
    normalized = config.replace("\r\n", "\n").replace("\r", "\n")
    pattern = re.compile(
        rf"^[ \t]*<{re.escape(tag)}>[ \t]*\n.*?^[ \t]*</{re.escape(tag)}>[ \t]*$",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(normalized)
    return match.group(0).strip("\n") if match else ""


def _line_bytes(raw: str) -> int:
    """Length of ``raw`` as OpenVPN's line buffer counts it (UTF-8 bytes)."""
    return len(raw.encode("utf-8"))


def harden_ovpn_lines(lines: List[str]) -> List[str]:
    """Return ``lines`` with :data:`HARDENING_DIRECTIVES` in force.

    The hardening lines go FIRST, because ``pull-filter`` applies the first
    matching filter: a later ``pull-filter accept "dhcp-option"`` in a tampered
    profile can then never win.  Copies of them already present elsewhere in
    ``lines`` are dropped so the result carries each exactly once.
    """
    wanted = {" ".join(line.split()) for line in HARDENING_DIRECTIVES}
    kept = [line for line in lines if " ".join(line.split()) not in wanted]
    return list(HARDENING_DIRECTIVES) + kept


def sanitize_ovpn_config(config: str) -> str:
    """Strip dangerous/runtime-managed directives from an untrusted OpenVPN config.

    * Directives are matched on their first token, which must be a plain option
      name: OpenVPN strips a leading ``--`` from config-file directives, so
      ``--up x`` is ``up x`` and any non-alphanumeric first token is dropped.
    * Lines longer than :data:`MAX_OVPN_LINE` UTF-8 bytes are dropped (OpenVPN
      would split them and parse the tail as a new directive), and so is any
      directive line carrying a non-ASCII character: no option needs one, and
      a multi-byte line is how the byte cap used to be slipped past.
    * Only the inline blocks in :data:`ALLOWED_INLINE_BLOCKS` are kept, with
      their tags normalised; block bodies may not contain tag characters.
    * ``http-proxy``/``socks-proxy`` are truncated to host and port.
    * ``dns-updown`` is only kept as the exact ``dns-updown disable``.
    * A bare ``key-direction`` is dropped when no ``<tls-auth>`` block is present
      (OpenVPN 2.7.9 rejects ``key-direction`` without ``tls-auth``).
    """
    normalized = (config or "").replace("\r\n", "\n").replace("\r", "\n")
    has_tls_auth = bool(extract_inline_block(normalized, "tls-auth"))
    cleaned: List[str] = []
    in_inline: Optional[str] = None
    skip_inline: Optional[str] = None

    for raw in normalized.splitlines():
        stripped = raw.strip()
        if skip_inline is not None:
            if stripped.lower() == f"</{skip_inline}>":
                skip_inline = None
            continue
        if in_inline is not None:
            if stripped.lower() == f"</{in_inline}>":
                cleaned.append(f"</{in_inline}>")
                in_inline = None
                continue
            # Key material never contains tag characters, and OpenVPN may end
            # a block on a line this filter would not; such lines and overlong
            # ones (split by OpenVPN's line buffer) are dropped.
            if "<" in stripped or ">" in stripped or _line_bytes(raw) > MAX_OVPN_LINE:
                continue
            cleaned.append(stripped)
            continue

        if _line_bytes(raw) > MAX_OVPN_LINE or not stripped.isascii():
            continue

        if stripped.startswith("<"):
            if (
                not stripped.endswith(">")
                or stripped.startswith("</")
                or any(ch in stripped for ch in _TAG_FORBIDDEN)
            ):
                continue
            tag = stripped[1:-1].strip().lower()
            if tag not in ALLOWED_INLINE_BLOCKS:
                skip_inline = tag
                continue
            in_inline = tag
            cleaned.append(f"<{tag}>")
            continue

        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue

        tokens = stripped.split()
        # OpenVPN strips a leading "--" from config directives, so "--up x"
        # is "up x": only plain option names are passed through.
        if not _DIRECTIVE_RE.fullmatch(tokens[0]):
            continue
        directive = tokens[0].lower()
        if directive in DANGEROUS_OVPN_DIRECTIVES:
            continue
        if directive in PROXY_DIRECTIVES:
            # host and port only: a third argument names a credentials file
            # that root would read and send to the proxy.
            if len(tokens) < 3:
                continue
            cleaned.append(" ".join(tokens[:3]))
            continue
        if directive == "dns-updown" and " ".join(stripped.lower().split()) != "dns-updown disable":
            continue
        if directive == "key-direction" and not has_tls_auth:
            continue
        cleaned.append(stripped)

    return ("\n".join(cleaned) + "\n") if cleaned else ""
