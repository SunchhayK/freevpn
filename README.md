# FreeVPN (`us-proxy`)

A zero-dependency, account-free VPN and proxy suite built on Python 3.11+ standard library and native SwiftUI. Route traffic through free public relays in any supported country across four surfaces:

- **macOS menu bar app (`FreeVPN.app`):** Native SwiftUI app with one-click OpenVPN switching, `pf` kill switch, live speed stats, global hotkey, Preferences window, offline detection with auto-reconnect, connection history, and built-in diagnostics.
- **Home gateway & Phone PWA (`freevpn-gateway`):** Dockerized Linux OpenVPN + WireGuard + `sing-box` Quick Tunnel gateway with a mobile-first PWA (dark/light themes, multi-language i18n, offline service worker, multi-device QR provisioning, 30-day usage charts, schedules, and leak testing).
- **Local HTTP & SOCKS5 forward proxy (`us-proxy start`):** Asyncio proxy with automatic upstream failover (Tor, validated public proxy pool, or direct), split-tunnel routing rules, PAC generation, HTTP Basic/SOCKS5 authentication, and live stats.
- **Full CLI toolkit (`us-proxy`):** Layered TOML configuration, named profiles, shell completions (`bash`/`zsh`/`fish`), provider caching with circuit breakers, Beta-Bernoulli relay reputation scoring, `doctor`, `leaktest`, Prometheus/JSON `metrics`, and remote `gateway-admin`.

No accounts, no commercial VPN subscriptions, and no third-party Python runtime dependencies.

## Quick start

### macOS system-wide VPN + menu bar app

```bash
# Optional one-time setup for passwordless connect/disconnect/kill-switch
./us-proxy vpn helper install

# Launch the native macOS menu bar app (or build macos/build/FreeVPN.app)
./us-proxy-menu
./macos/build-app.sh

# Or drive the system-wide tunnel from the terminal
./us-proxy vpn start                 # lowest-latency US relay across all providers
./us-proxy vpn start -c SG           # Singapore (accepts ISO codes or names)
./us-proxy vpn status                # tunnel state, bytes, egress IP, kill switch
./us-proxy vpn rotate                # switch to the next fastest provider/relay
./us-proxy vpn stop                  # disconnect and restore DNS + pf firewall
```

### Home gateway for iPhone & Android (Docker)

```bash
docker compose up -d --build
```

Open `http://<server-lan-ip>:8787` (or your HTTPS reverse-proxy/Cloudflare Tunnel URL) on your phone, add it to the home screen, and tap **Phone Setup**.

### Local HTTP & SOCKS5 proxy

```bash
# Start HTTP proxy on 127.0.0.1:8080 (+ optional SOCKS5, rules, and auth)
./us-proxy start --socks-port 1080 --rules rules.txt --auth user:pass

# Verify egress
curl -x http://user:pass@127.0.0.1:8080 https://ipinfo.io
curl --socks5-hostname user:pass@127.0.0.1:1080 https://ipinfo.io

# Background mode
./us-proxy start --daemon
./us-proxy status
./us-proxy proxy-stats
./us-proxy stop
```

## Requirements

- **Python 3.11+** (standard library only at runtime; no `pip install` needed)
- **macOS 13+ / Swift 6** (optional, only for building `FreeVPN.app`)
- **OpenVPN** (`brew install openvpn`) for `us-proxy vpn ...`
- **Tor** (`brew install tor`) for `--mode tor` / `auto`
- **Docker** (Linux host with `/dev/net/tun` and `NET_ADMIN`) for `freevpn-gateway`

Everything portable (HTTP/SOCKS5 proxy, routing, pool, Tor, VPNGate export/share, `doctor`, `leaktest`, `config`, `profile`, `completion`, `gateway-admin`) runs on macOS, Linux, and Windows (`py -3 us-proxy <cmd>`, `us-proxy.cmd`, or `python3 -m us_proxy <cmd>`). Only `us-proxy mac ...` and `us-proxy vpn ...` require macOS.

## Choosing an egress country & provider

Every command defaults to `US` and accepts ISO alpha-2 codes or common names/aliases (`SG`, `singapore`, `uk`, `United Kingdom`, `DE`, `JP`, etc.):

```bash
./us-proxy countries                      # selectable codes and aliases
./us-proxy vpn providers                  # active OpenVPN providers and counts
./us-proxy vpn countries --probe          # live countries with measured RTT
./us-proxy vpn list -c JP --probe         # relays ranked by measured latency
./us-proxy vpn start -c JP                # auto-picks the fastest provider
./us-proxy vpn start -c JP --provider riseup
```

OpenVPN relays are aggregated across five no-account providers: `vpngate`, `vpngate-mirror`, `riseup`, `coopvpn`, and `vpnbook` (public rotating login read from its OpenVPN page). In `auto` mode, FreeVPN probes TCP/UDP relays in parallel (using real OpenVPN `P_CONTROL_HARD_RESET_CLIENT_V2` handshakes for UDP), combines measured latency with persisted relay reputation, and rotates across providers rather than retrying the same one.

## Local proxy, SOCKS5 & split-tunnel routing

`us-proxy start` runs an asyncio server handling plain HTTP, HTTPS `CONNECT`, and optional SOCKS5 (`--socks-port`):

| Mode | Upstream |
| --- | --- |
| `auto` (default) | Local Tor daemon pinned to `{country}` first; falls back to the validated public proxy pool |
| `pool` | Live validated public HTTP proxies with exponential backoff and disk-cached pool state |
| `tor` | Local Tor daemon (`--ExitNodes {cc} --StrictNodes 1`) |
| `direct` | Direct egress without an upstream (useful for testing routing or PAC rules) |

Failover happens before `200 Connection Established` is returned to the client, so dead proxies never leave half-open tunnels.

### Split-tunnel rules & PAC files

Write one rule per line (`direct`, `proxy`, or `block`) matching domains, wildcards, exact hosts, IPs, CIDRs, or `host:port` targets:

```text
# Bypass internal hosts and corporate domains
direct *.corp.local
direct 10.0.0.0/8

# Block tracking hosts
block *.doubleclick.net

# Force everything else through the proxy
proxy *
```

Private, loopback, and link-local destinations bypass the proxy automatically unless `--no-builtin` is used. Inspect rules or export a browser PAC script:

```bash
./us-proxy route check github.com 192.168.1.1 ads.doubleclick.net --rules rules.txt
./us-proxy route pac --rules rules.txt --output proxy.pac
```

When the proxy is running, clients on the proxy host can also fetch the live PAC file at `http://127.0.0.1:8080/proxy.pac` and JSON counters at `http://127.0.0.1:8080/__us-proxy/stats` (or via `./us-proxy proxy-stats`). Clients on other machines need credentials (`--auth`) for these endpoints; `--public-pac` serves the PAC to them without credentials, with the rule-origin comments stripped.

### Exposing the proxy to other machines

The default bind is `127.0.0.1`. With `--host 0.0.0.0` (or a LAN address) the proxy warns when no authentication is configured, and clients that are not on the proxy host are kept from using it as a pivot: destinations that are loopback, unspecified, link-local (`169.254.0.0/16`, cloud metadata, `fe80::/10`), multicast or reserved are refused with `403` / SOCKS5 reply `0x02`, as are RFC 1918, CGNAT (`100.64.0.0/10`) and the proxy host's own addresses unless `--allow-lan-destinations` is passed. `direct` connections re-check every resolved address, so a public name that points at an internal address is refused too. Destinations are canonicalised first (`127.1`, `0x7f000001` and `2130706433` are `127.0.0.1`) and must be valid DNS names or IP literals. Clients on the proxy host itself keep full access to their own LAN.

Resource caps: `--max-connections` (default 512 concurrent client connections; excess connections get a `503` or SOCKS5 `no acceptable methods`), `--max-connections-per-peer` (default 64 per remote client address; clients on the proxy host itself are only bound by the global cap) and `--idle-timeout` (default 600 s with no traffic in either direction; `0` disables). Requests carrying both `Transfer-Encoding` and `Content-Length` are rejected, as are malformed or conflicting `Content-Length` values; chunked request bodies are decoded (up to 4 MiB) and every body is forwarded with a single canonical `Content-Length`.

`us-proxy stop` only signals a PID it can tie to the proxy that wrote `~/.us-proxy/proxy.state` (the proxy answering on the recorded port, or a `us_proxy` command line with a matching process start time); a stale state file is removed without stopping anything.

### Authentication & routing clients

- Pass `--auth-file PATH` (a file containing `USER:PASS`, ideally mode `0600`), `--auth USER:PASS` (visible in `ps`, so the proxy warns) or set `US_PROXY_AUTH=USER:PASS` to require HTTP `Proxy-Authorization` Basic auth and SOCKS5 username/password auth.
- **macOS system proxy:** `./us-proxy mac on`, `./us-proxy mac status`, `./us-proxy mac off`.
- **Shell / CLI:** Export `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY` pointing at `http://127.0.0.1:8080` (or `socks5h://127.0.0.1:1080`).

## macOS VPN tunnel & menu bar app

### Privileged helper (`v5`)

OpenVPN needs root to create `utun` interfaces and manage the `pf` kill switch. Running `./us-proxy vpn helper install` once (or clicking **Enable One-Click** in `FreeVPN.app`) installs `/usr/local/libexec/us-proxy-helper` and a single-command `/etc/sudoers.d/us-proxy` rule so connect, disconnect, rotate, DNS switching, and firewall toggles need no further admin prompts.

Helper `v5` validates usernames, confines state directories inside `~/.us-proxy`, enforces symlink checks on PID/log/socket files, verifies `utun` interfaces and IPv4 relay literals, and sanitizes OpenVPN configs (blocking `--`-prefixed dangerous directives, lines over 240 UTF-8 bytes or containing non-ASCII characters, `http-proxy` credential file reads, and inline block escapes). It re-asserts the client-side guards against pushed options (`route-nopull`, a local `redirect-gateway def1`, and `pull-filter ignore` for `dhcp-option`, IPv6 set-up, `setenv` and `block-outside-dns`) ahead of whatever the profile on disk says, launches OpenVPN with `--script-security 1` *after* `--config` so a profile cannot override it, and makes the root management socket owner-only. An installed `v4` helper reports `NEEDS UPDATE (helper version mismatch)` in `./us-proxy vpn helper status` and in `FreeVPN.app`; run `./us-proxy vpn helper install` again (one admin prompt) to upgrade. Until then the tunnel still works through per-step admin prompts.

### Tunnel safety, history & watchdog

- **Kill switch (`pf` anchor `com.usproxy`):** Blocks outbound IPv4 and IPv6 traffic outside `lo`, `utun`, DHCP, LAN, link-local, and active relays. Rules stay armed if OpenVPN crashes unexpectedly and across every automated reconnect (`vpn rotate`, a server switch, `vpn-watch`, the app's auto-reconnect): the anchor is widened for the new relays in the same step that launches the replacement, then narrowed again once the new exit is verified. If the reconnect fails the host stays blocked and `vpn status` says `Kill switch : ON` with the tunnel `STOPPED` (`"kill switch armed, tunnel down"` in `--json`). Only `us-proxy vpn stop` (or a start with `--no-killswitch`) removes the rules. A removal whose admin prompt was cancelled is recorded as a pending cleanup, never as an armed kill switch; `vpn status` then reports it as unknown until `vpn stop` retries it.
- **Pushed options:** The macOS profile carries `route-nopull` plus its own `redirect-gateway def1`, so a relay cannot push LAN routes, resolvers, IPv6 set-up, `setenv` or `block-outside-dns` onto the Mac; relays only provide the exit.
- **Management socket:** OpenVPN's root management socket (`~/.us-proxy/openvpn/manage.sock`) is handed to your user and made owner-only (`0600`) at every start, so another local account cannot signal or query the tunnel. The trust boundary is your own macOS account.
- **In-tunnel DNS:** Switches the active macOS network service to `1.1.1.1` / `9.9.9.9` after confirming resolution through the tunnel, and restores previous resolvers on stop.
- **Session history, favorites & watchdog:**
  ```bash
  ./us-proxy vpn-history --limit 20         # sessions, durations, RX/TX totals
  ./us-proxy vpn-favorites add SG riseup    # save ordered shortcuts
  ./us-proxy vpn-watch --interval 15        # auto-rotate if the tunnel drops
  ```
- **Manual firewall recovery:** If a stop is ever interrupted, run `sudo pfctl -a com.usproxy -F rules` or `./us-proxy vpn stop`.

### Native macOS app (`FreeVPN.app`)

Built with Swift 6 and SwiftUI (`macos/`), wrapping the `--json` CLI:

- A focused popover: one status card (Protected / Not protected / Switching / No internet, exit location and provider, kill switch state) with a single full-width button that names its target ("Connect to 🇺🇸 United States", Disconnect, Cancel while connecting, Stop Reconnecting), a switch-server button and a ↓/↑/IP line while connected, then a searchable, latency-sorted location list with a "Provider: Any" menu, favorites and per-country provider/server details. Speed test, refresh, history, settings, One-Click Connect, session time, version (`FreeVPN v3.6.0`, `Helper v5`) and Quit live in the **⋯** menu.
- Menu bar live status modes (icon, country code, and optional real-time down/up speed).
- **Preferences window** with five tabs: **General** (Launch at Login, default country/provider, menu bar display, About), **Connection** (macOS notifications, auto-reconnect with exponential backoff on drops or network recovery via `NWPathMonitor`), **Shortcut** (custom global hotkey recorder), **History** (session log and totals), and **Diagnostics** (live `us-proxy doctor --json` checks).

## Home gateway & Phone PWA (Docker)

`docker compose up -d --build` builds and starts `freevpn-gateway` on TCP `8787` (PWA, API, Quick Tunnel WebSocket `/ws`) and UDP `51820` (WireGuard), with a built-in Docker `HEALTHCHECK` against `/healthz`.

### Ways to connect a phone

| Method | Works on | Client app | Notes |
| --- | --- | --- | --- |
| **Apple Network Relay** (iPhone/iPad/Mac, no app) | iOS 17+ and macOS 14+, anywhere | None: a `.mobileconfig` profile | `freevpn-relay` HTTP/2 `CONNECT` server on `8443` (TCP only), same `fwmark 0x100` kill switch. Optional, see below. |
| **Quick Tunnel** (recommended) | 4G/5G and any Wi-Fi (works behind Cloudflare Tunnel) | Hiddify, Streisand, sing-box, v2rayNG | Local `sing-box` VLESS-over-WebSocket spliced on `/ws` with `fwmark 0x100` kill switch; one-tap import links & QR codes. |
| **Direct OpenVPN** | Anywhere | OpenVPN Connect | Direct `.ovpn` profile bypassing the home server (cert-only for Riseup/CoopVPN; `vpn`/`vpn` for VPNGate; the current `vpnbook` login for VPNBook). |
| **WireGuard** | Home Wi-Fi or forwarded UDP `51820` | WireGuard | Multi-device peer management with per-device QR codes and `.conf` downloads. |

Tailscale exit node remains available as an opt-in legacy mode (`FREEVPN_ENABLE_TAILSCALE=1`).

### Home Server exit (your own country)

The gateway can also be an exit itself. Pick the home server's own country (for a gateway in Phnom Penh, **Cambodia (`KH`)**) or the **Home Server** provider, and traffic from Apple Network Relay, Quick Tunnel, WireGuard and Tailscale leaves straight out the home internet connection instead of an OpenVPN relay.

- **Location.** At boot, while no OpenVPN tunnel is up, the gateway looks up its own public IP, country, city and region. `FREEVPN_HOME_COUNTRY`, `FREEVPN_HOME_CITY` and `FREEVPN_HOME_REGION` override what it finds, which helps when a geolocation database places the IP in the wrong country. `FREEVPN_HOME_ENABLE=0` hides the exit.
- **Picking it.** The home country gets a quick pill on the PWA home screen and leads the country list with a **Home** tag. In Auto mode, tapping that country uses the home exit; pin a provider such as VPNGate to use an OpenVPN relay in the same country instead. From a terminal: `./us-proxy gateway-admin connect -c KH` or `--provider home`.
- **Behavior.** The status shows `mode: "home"`, provider `home` and the home IP. The kill switch does not block it, because `eth0` is the chosen exit. Rotate is a no-op (there is one direct route), and the watchdog never fails over to OpenVPN. Switching between Home and any OpenVPN country, or disconnecting, works like any other switch.
- **Data usage.** Session history and usage count WireGuard/Tailscale bytes through a dedicated `FREEVPN_HOME_ACCT` iptables chain plus Quick Tunnel and Apple Network Relay bytes, so WireGuard's outer packets and PWA traffic are not double-counted.
- **Direct OpenVPN** has no `.ovpn` for this exit: use Apple Network Relay, Quick Tunnel or WireGuard.

### Phone setup in 2 taps

1. **Pair without typing.** Open the PWA on a computer and tap **Set up phone** to get a one-time QR code, or run `./us-proxy gateway-admin pair --origin https://vpn.example.com`. Scan it with the phone camera. The link (`/setup?pair=CODE`) unlocks the PWA on the phone, so nobody types `FREEVPN_TOKEN`. Codes are random, single-use, and expire after 5 minutes by default (30 to 1800 seconds). A paired phone holds the full `FREEVPN_TOKEN`, not a per-phone key, so cutting off one phone means changing `FREEVPN_TOKEN` and pairing every device again.
2. **Install and import.** The setup sheet detects iPhone or Android and shows one store link (Hiddify) and one **1-Tap Import into Hiddify** button. Streisand, sing-box and v2rayNG are one chip away. A live banner turns green when the phone connects.
3. **Auto-connect on phone arrival.** When a phone turns on its Quick Tunnel while the gateway VPN is idle, the gateway starts the VPN in the last-used country. It does not do this within 60 seconds of an explicit Disconnect, or for 30 minutes if a phone was connected when you disconnected. Turn it off under **Settings → Schedule → Auto-connect VPN when phone connects**, or run `gateway-admin schedule set --phone-auto-connect off`.

Direct OpenVPN, WireGuard and Tailscale stay available under **Other methods** in the same sheet.

### iPhone & Mac without an app (Apple Network Relay)

iOS 17+ and macOS 14+ accept a `com.apple.relay.managed` profile installed by hand, with no MDM. The gateway's `freevpn-relay` (Go, stdlib only) then carries every TCP flow as an authenticated HTTP/2 `CONNECT` stream. Its sockets and DNS (`1.1.1.1`/`9.9.9.9`) carry `fwmark 0x100`, so they leave through `tun0` under the same kill switch as the Quick Tunnel. Loopback, private, link-local and CGNAT destinations are refused.

The relay needs a public TLS hostname. With Tailscale Funnel on the host, no VPS is needed:

```bash
sudo tailscale cert --cert-file /srv/freevpn-certs/relay.crt --key-file /srv/freevpn-certs/relay.key your-host.your-tailnet.ts.net
sudo tailscale funnel --bg --tcp=443 tcp://127.0.0.1:8443
```

Then publish `127.0.0.1:8443:8443/tcp`, mount the certificate directory at `/certs:ro`, and set `FREEVPN_RELAY_HOST` (see [docker-compose.override.example.yml](docker-compose.override.example.yml)). The relay starts only when the host is set and both certificate files exist and are readable by root inside the container; a renewed certificate is picked up without a restart. The container runs without `CAP_DAC_OVERRIDE`, so a key issued by an unprivileged user (`acme.sh`, `tailscale cert` without `sudo`) must be made root-readable (`sudo chown root:root relay.key && sudo chmod 0640 relay.key`); otherwise `/api/status` reports `relay_error: "relay certificate not readable: ..."` instead of starting the relay. The relay authenticates its connect/activity reports to the gateway with its own internal secret (`/data/tunnel/relay_notify_key`), separate from the profile key phones hold.

On an iPhone, Phone Setup then leads with **Install FreeVPN Profile (No App)**, which opens a FreeVPN install page (`/install`) that stays on screen while iOS downloads the profile. Tap Allow and Close, then open the Settings app yourself and tap **Profile Downloaded** at the top → Install. iOS 27 Safari can't open Settings from a web page, so the sheet lists these steps instead of linking there. iOS deletes a downloaded profile after 8 minutes, so the sheet counts down and offers a fresh download. The banner turns green only when the iPhone's own IP matches the gateway VPN IP. Hiddify stays one tap away under **Prefer an app or need UDP?**. On a Mac, the setup sheet adds **Use on this Mac (No App)**. Turn the relay on or off in Settings → General → VPN & Device Management. The profile keeps the PWA host, the relay host, `localhost` and `.local` direct. Relay connections count as phone arrivals, so **Auto-connect VPN when phone connects** works the same way.

### Phone PWA features

- **Compact home screen:** the power button, one-tap country pills (favorites, the Home Server country, plus US, GB, JP, SG, DE) and the country list. Telemetry and tools sit under **Details & tools**, which is collapsed by default on phones.
- **Home-screen shortcuts:** long-press the installed app icon for **Toggle VPN**, **Connect US**, **Rotate Server** and **Phone Setup**. The same URLs work from iOS Shortcuts, the Action Button or a bookmark: `/?action=toggle`, `/?action=connect&country=JP`, `/?action=disconnect`, `/?action=rotate`, `/setup`. Settings lists them with copy buttons.
- **Dark & light themes** (`System`, `Light`, `Dark`) and **multi-language i18n** applied live without reloads.
- **Root-scoped Service Worker (`/sw.js`)** with app-shell caching and an offline banner.
- **Interactive sheets:**
  - **Devices:** Add, rename, inspect handshake/traffic, download `.conf`/QR, or revoke WireGuard peers.
  - **History & Usage:** Today/month totals, 30-day usage bar chart, and session log.
  - **Diagnostics:** Gateway health checks and live IPv4/IPv6/DNS/WebRTC leak tests.
  - **Settings:** Theme, language, auto-rotate interval, auto-connect on startup, phone auto-connect, quiet hours, 1-tap phone shortcuts (signed with a per-install nonce so only your own shortcuts run unasked), gateway access (rotate the admin token, forget this gateway), version badge (`v3.6.0` in bottom bar and Settings), and keyboard shortcuts (`c`, `r`, `/`, `?`, `Esc`).

### Gateway environment variables

Configure in `docker-compose.yml` or `docker-compose.override.yml` (see [docker-compose.override.example.yml](docker-compose.override.example.yml)):

- `FREEVPN_PUBLIC_URL`: Public `https://` origin used for phone deep links and QR codes. Default empty (not configured): links use whatever address the phone opened the PWA with.
- `FREEVPN_TOKEN`: Bearer token protecting `/api/*` and `/metrics` (the PWA prompts once; `/healthz` stays unauthenticated for container probes). When it is empty and the gateway listens on a non-loopback address, a random token is generated at first start, stored 0600 at `/data/web_token`, and reused on later starts; read it with `docker compose exec freevpn-gateway cat /data/web_token` or pair a phone from the PWA. Set `FREEVPN_INSECURE_NO_TOKEN=1` only to run deliberately open on a trusted network.
- `FREEVPN_ALLOWED_HOSTS`: Comma list of extra host names the gateway answers for. Requests whose `Host` is not an IP literal, `localhost`, a LAN-style name (`.local`, `.lan`, `.home.arpa`, `.internal`, `.ts.net`), the `FREEVPN_PUBLIC_URL` host, a WireGuard preset host, or in this list get `421` (defeats DNS rebinding).
- `FREEVPN_TRUSTED_PROXIES`: Comma list of CIDRs whose `X-Forwarded-Host` / `X-Forwarded-Proto` / `CF-Visitor` / `CF-Connecting-IP` / `X-Forwarded-For` headers are honoured; loopback peers always are. Other peers' forwarding headers are ignored. Behind a trusted proxy the pairing-claim rate limit and the per-address Quick Tunnel cap are keyed on the forwarded client address, so one busy proxy never counts as a single client.

**Reverse proxy / Cloudflare Tunnel notes.** The gateway builds pairing links, QR codes and phone profiles from the request it receives, and refuses browser `POST`s whose `Origin` does not name it. For that to work behind a proxy:

- Preserve the public host name: `proxy_set_header Host $host;` (nginx), `passHostHeader=true` (Traefik, the default), or leave cloudflared's default `httpHostHeader` alone. Alternatively send `X-Forwarded-Host` / `X-Forwarded-Proto` from a trusted proxy, or list the public name in `FREEVPN_ALLOWED_HOSTS` / `FREEVPN_PUBLIC_URL`; an `Origin` that names a configured host is accepted even when the proxy rewrote `Host`.
- When the proxy is not on loopback (cloudflared on the Docker host, or a sibling container), add its network so `https://` and the real client address are recognised, e.g. in `docker-compose.override.yml`:

  ```yaml
  # environment:
  #   FREEVPN_PUBLIC_URL: "https://vpn.example.com"
  #   FREEVPN_TRUSTED_PROXIES: "172.16.0.0/12"   # Docker bridge / compose networks
  ```

- A gateway bound to a non-loopback address without `FREEVPN_PUBLIC_URL` prints a one-line startup warning that links will use the request origin and that a proxy needs `FREEVPN_TRUSTED_PROXIES`.
- `FREEVPN_WG_LAN` / `FREEVPN_WG_PUBLIC`: WireGuard endpoint presets shown in the setup sheet. Default empty (not configured): the sheet offers no LAN/public preset and a generated `.conf` carries a `127.0.0.1` placeholder endpoint until one is set or typed in.

`docker-compose.yml` ships no host names or addresses of its own; every deployment-specific value comes from `.env` or `docker-compose.override.yml`.

- `FREEVPN_ENABLE_TAILSCALE=1`: Start `tailscaled` at boot.
- `FREEVPN_HOME_ENABLE` (default `1`), `FREEVPN_HOME_COUNTRY`, `FREEVPN_HOME_CITY`, `FREEVPN_HOME_REGION`: The Home Server exit and its location (detected at boot when unset). See [Home Server exit](#home-server-exit-your-own-country).
- `FREEVPN_RELAY_HOST`: Public TLS hostname of the Apple Network Relay (empty disables it). `FREEVPN_RELAY_PORT` (default `443`) is the port in the profile, `FREEVPN_RELAY_LISTEN_PORT` (default `8443`) the container listen port, and `FREEVPN_RELAY_CERT` / `FREEVPN_RELAY_KEY` (default `/certs/relay.crt`, `/certs/relay.key`) the certificate.
- `FREEVPN_SETUP_VERSION` (default `2`, never lower): Phone Setup version the web app requires. A browser that finished an older setup opens Phone Setup locked until it reinstalls the relay profile, imports into Hiddify, or confirms. Raise it to send everyone through setup again.
- `FREEVPN_MIN_RELAY_PROFILE_VERSION` (default `0`, off): Passed to `freevpn-relay --min-profile-version`. Relay profiles older than this get `403` with `Proxy-Status: freevpn-relay; error=proxy_configuration_error`. Profiles from before v2 send no `X-FreeVPN-Profile-Version` header and count as v1.

### Container hardening

`docker-compose.yml` runs the gateway with `cap_drop: [ALL]` plus `NET_ADMIN` only (wg0, tun0, policy routing and iptables-nft; nothing needs `NET_RAW`), `no-new-privileges`, and `pids_limit: 512`. Dropping `CAP_DAC_OVERRIDE` means root inside the container reads a bind-mounted `/certs` only if the files are readable by root (chown them, or add `DAC_READ_SEARCH` to `cap_add` as the example override shows); an unreadable certificate is reported as `relay_error`, never a crash. `read_only: true` is left as a commented example in [docker-compose.override.example.yml](docker-compose.override.example.yml) because the gateway must rewrite `/etc/resolv.conf` at boot to keep DNS off Docker's host-side stub. Dropping every capability also drops `CAP_DAC_OVERRIDE`: a bind-mounted `/certs` or `/data` owned by another user must be readable (and `/data` writable) by root, e.g. `0640 root:root`.

Inside the container the firewall also filters INPUT on every refresh (`FREEVPN_IN`/`FREEVPN_IN6`): nothing new may reach the gateway from `tun0` (the relay side), and WireGuard/Tailscale peers only reach TCP `8787`; `eth0` and `lo` are untouched. Quick Tunnel and Apple Network Relay traffic is refused to loopback, the gateway's own `eth0` address, the WireGuard subnet, RFC1918, link-local and CGNAT destinations both in sing-box's route rules and in the `FREEVPN_OUT` kill-switch chain, which ends in a REJECT in every state so nothing marked ever falls through to the default policy. Each refresh swaps both chains in one atomic `iptables-restore --noflush` commit and checks every command; if a refresh fails (for example a fork refused under `pids_limit`) the minimal closed set is installed instead, `/api/status` reports it as `firewall_error`, and the watchdog retries. The OpenVPN profile uses `route-nopull` plus its own `redirect-gateway def1`, so no route pushed by a relay is ever installed (a prefix filter such as `route 10.` can be sidestepped with a double space or an octal octet), and it still ignores pushed `dhcp-option`, IPv6, `setenv` and `block-outside-dns` options. A pid file left by the previous container is only trusted while `/proc/<pid>/comm` is still `openvpn`. An armed kill switch survives a container restart: the gateway comes back closed and re-dials the last country instead of falling open, and connects the gateway starts on its own (phone arrival, boot schedule, phone setup) dial with the kill switch closed too.

### Remote administration (`gateway-admin`)

Manage a running gateway from any terminal using the same bearer token. Pass it through the environment or a `0600` file; `--token SECRET` also works but lands in `ps` output and shell history, so it prints a warning:

```bash
export FREEVPN_URL=https://vpn.example.com
export FREEVPN_TOKEN=your-secret-token            # or: --token-file ~/.freevpn-token (chmod 600)

./us-proxy gateway-admin --token-file ~/.freevpn-token status
./us-proxy gateway-admin status
./us-proxy gateway-admin connect -c KH             # Home Server exit (Cambodia)
./us-proxy gateway-admin connect -c JP --provider riseup --background
./us-proxy gateway-admin disconnect
./us-proxy gateway-admin devices list
./us-proxy gateway-admin devices add "Pixel 9" --qr -o pixel9.conf  # saved mode 0600
./us-proxy gateway-admin history --limit 20
./us-proxy gateway-admin usage --days 30
./us-proxy gateway-admin schedule set --auto-rotate 60 --quiet 23:00-07:00
./us-proxy gateway-admin favorites add JP --provider auto
./us-proxy gateway-admin pair --ttl 300            # one-time magic link + terminal QR
```

### Gateway HTTP API

All `/api/*` endpoints (except `/api/pair/claim`, where failed attempts are rate limited per client, and the loopback-only `/api/relay/event`) and `/metrics` require `Authorization: Bearer <FREEVPN_TOKEN>`. The token is never accepted in a query string: the PWA downloads profiles with the bearer header and saves the file itself, and the `.ovpn` QR for a phone carries the per-install profile key (`?key=`), which opens the profile routes only. `POST /api/token/rotate` replaces the generated token (`/data/web_token`) and returns the new one once; every other paired device must pair again. `POST` requests must carry `Content-Type: application/json`, and a mismatching `Origin` header is refused. `/healthz` is always unauthenticated and reports only `ok` and `service`. `/ws` sessions count as a phone only once sing-box has answered the VLESS header; an upgrade that never authenticates is dropped after 20 seconds, and each client address may hold at most 64 concurrent sessions (256 overall).

| Endpoint | Methods | Purpose |
| --- | --- | --- |
| `/healthz` | `GET` | Liveness check (`{"ok": true, "service": "freevpn-gateway"}`) |
| `/metrics` | `GET` | Prometheus `0.0.4` text exposition format |
| `/sw.js` | `GET` | Root-scoped PWA service worker |
| `/ws` | `GET` | Quick Tunnel VLESS WebSocket upgrade |
| `/setup` | `GET` | PWA opened straight into Phone Setup (`?pair=CODE` claims a pairing code) |
| `/api/pair` | `POST` | Mint a one-time pairing code, `pair_url` and QR |
| `/api/pair/claim` | `POST` | **Unauthenticated:** trade a live pairing code for the gateway token, once |
| `/api/token/rotate` | `POST` | Replace the generated admin token; returns the new token once (PWA: Settings → Gateway access) |
| `/api/phone/prepare` | `POST` | Quick Tunnel import data; starts the VPN in the background if it is idle |
| `/api/relay/config` | `GET` | Apple Network Relay state, relay URL and profile download link |
| `/api/relay/apple.mobileconfig` | `GET` | The no-app `.mobileconfig` (also accepts `?key=` with the profile key, for Safari downloads) |
| `/api/relay/event` | `POST` | **Internal:** `freevpn-relay` connect/activity/disconnect reports; loopback only, `X-FreeVPN-Internal-Key` required |
| `/api/status`, `/api/providers`, `/api/countries`, `/api/servers` | `GET` | Live gateway state, providers, countries, and latency-probed relays |
| `/api/connect`, `/api/disconnect`, `/api/rotate`, `/api/probe`, `/api/killswitch`, `/api/speedtest` | `POST` | Async tunnel lifecycle, probing, kill switch, and throughput test |
| `/api/tunnel/config`, `/api/tunnel/singbox.json`, `/api/tunnel/sub`, `/api/ovpn/profile`, `/api/wireguard/config` | `GET` | Client provisioning payloads and QR configs |
| `/api/devices`, `/api/devices/config` | `GET` | List WireGuard peers and fetch per-device `.conf`/QR |
| `/api/devices`, `/api/devices/rename`, `/api/devices/remove` | `POST` | Add, rename, and revoke WireGuard peers |
| `/api/history`, `/api/usage`, `/api/schedule`, `/api/favorites` | `GET` | Session history, 30-day usage, scheduler config, and favorites |
| `/api/history/clear`, `/api/schedule`, `/api/favorites` | `POST` | Clear history, update schedule/quiet hours, and update favorites |
| `/api/diagnostics`, `/api/leaktest`, `/api/metrics`, `/api/version` | `GET` / `POST` | Gateway health checks, leak tests, metrics (JSON or `?format=prometheus`), and version info |
| `/api/reputation`, `/api/reputation/forget`, `/api/cache` | `GET` / `POST` | Relay reputation scores and provider cache/circuit-breaker status |

## Provider caching & relay reputation

Provider fetches (`us_proxy/provider_cache.py`) use conditional HTTP requests (`ETag` / `Last-Modified` / `304 Not Modified`), atomic disk snapshots, stale-while-revalidate background refreshes, transient retries with jittered backoff, and per-provider circuit breakers.

Connect outcomes, drops, RTTs, and throughput samples are stored in `~/.us-proxy/reputation.json` (or `/data` on the gateway) and scored with a time-decayed Beta-Bernoulli posterior (`us_proxy/scoring.py`):

```bash
./us-proxy reputation list --limit 15
./us-proxy reputation show riseup:198.51.100.10
./us-proxy reputation forget --provider vpngate
./us-proxy cache status
./us-proxy cache clear
```

## Diagnostics, leak testing & observability

```bash
./us-proxy doctor                       # full host check (binaries, helper, DNS, HTTPS, clock, VPN)
./us-proxy doctor --offline --json      # skip network checks; machine-readable output
./us-proxy leaktest -c US               # IPv4/IPv6 trace, DNS resolver whoami + geolocation, WebRTC check
./us-proxy geo-check                    # majority-vote geolocation consensus + ASN across providers
./us-proxy metrics --format prometheus  # Prometheus exposition output
```

Global logging flags work on every command: `--log-level debug|info|warning|error|critical`, `--log-format text|json`, `-v` / `-vv`, `-q`, and `--no-color` (also respects `NO_COLOR` and `FORCE_COLOR`).

## Configuration, profiles & shell completions

Unset CLI options resolve in strict precedence order: **CLI flags -> `US_PROXY_*` env vars -> `--profile NAME` -> `default_profile` -> `~/.config/us-proxy/config.toml` -> defaults**. Typos print did-you-mean suggestions.

```bash
./us-proxy config init                                      # write a starter TOML config
./us-proxy config set country SG
./us-proxy config show
./us-proxy profile create work --country JP --mode tor      # create a named profile
./us-proxy profile use work                                 # set default_profile
./us-proxy --profile work start

# Dynamic shell completions (reflects built-in and extension commands)
./us-proxy completion zsh  > ~/.zsh/completions/_us-proxy
./us-proxy completion bash > ~/.local/share/bash-completion/completions/us-proxy
./us-proxy completion fish > ~/.config/fish/completions/us-proxy.fish
```

## Sharing `.ovpn` profiles over LAN (no Docker)

For quick one-off sharing to an iPhone or Windows PC on the same Wi-Fi without running the gateway container:

```bash
./us-proxy vpngate share --country US --once      # serves embedded-cred .ovpn + terminal QR
./us-proxy vpngate export -c SG --embed-credentials -o sg.ovpn
```

Both commands run the provider's profile through the same OpenVPN sanitiser the tunnel uses (no `up`/`down`/`script-security`/`plugin` from the relay list reaches your client) and write the file owner-only (`0600`). `share` serves it at `http://<lan-ip>:<port>/<random-token>/<country>-vpn.ovpn`; only the printed URL and QR code carry the token, and every other path is a 404.

The VPNGate relay list itself is fetched over HTTPS (`https://www.vpngate.net/api/iphone/`, then the GitHub mirrors). The plain-HTTP copy is tried last and only when `US_PROXY_VPNGATE_ALLOW_HTTP=1` is set; `US_PROXY_VPNGATE_CSV_URLS` (comma-separated) still prepends your own mirrors.

## CLI command reference

| Command | Description |
| --- | --- |
| `us-proxy start [--host H] [--port P] [--socks-port S] [--mode M] [--rules FILE] [--auth U:P] [--pool-size N] [--daemon] [-c CC]` | Start the local HTTP/SOCKS5 proxy with optional split-tunnel rules and auth |
| `us-proxy stop [--timeout S]` | Stop the background proxy |
| `us-proxy status [-c CC]` | Proxy state, direct IP, proxied IP, and macOS system proxy state |
| `us-proxy test [--proxy URL] [-c CC]` | Measure connectivity, IP, country, and latency through the proxy |
| `us-proxy countries [--live]` | List selectable country codes and aliases |
| `us-proxy route check\|pac ...` | Explain split-tunnel decisions or generate a PAC file |
| `us-proxy proxy-stats [--host H] [--port P] [--json]` | Fetch live traffic, connection, and upstream counters from the local proxy |
| `us-proxy geo-check [--ip IP] [-c CC] [--json]` | Run multi-provider geolocation consensus with ASN and agreement score |
| `us-proxy pool list\|refresh [--limit N] [-c CC]` | Scrape, validate, and list free public HTTP proxies |
| `us-proxy tor start\|stop\|status [-c CC]` | Manage a local Tor daemon pinned to `{country}` exit nodes |
| `us-proxy mac on\|off\|status [--host H] [--port P] [--service S]` | Toggle the macOS HTTP/HTTPS system proxy |
| `us-proxy vpngate list\|export\|share\|countries ...` | Browse, export, or LAN-share VPNGate `.ovpn` profiles |
| `us-proxy vpn providers\|countries\|list\|start\|status\|rotate\|speedtest\|stop [--json]` | Control the macOS system-wide OpenVPN tunnel and `pf` kill switch |
| `us-proxy vpn helper install\|status\|uninstall [--json]` | Manage the one-time passwordless macOS root helper (`v5`) |
| `us-proxy vpn-history [--limit N] [--clear] [--json]` | Inspect or clear macOS VPN session history |
| `us-proxy vpn-favorites [list\|add\|remove] [--json]` | Manage ordered country/provider VPN shortcuts |
| `us-proxy vpn-watch [--interval S] [--max-failures N] [--once] [--json]` | Watch the macOS OpenVPN tunnel and auto-rotate on unexpected drops |
| `us-proxy gateway [--host H] [--port P] [--data-dir DIR]` | Run the Linux WireGuard + OpenVPN + Quick Tunnel gateway and PWA |
| `us-proxy gateway-admin [--url U] [--token-file F] status\|connect\|disconnect\|devices\|history\|usage\|schedule\|favorites\|pair` | Manage a running Linux gateway remotely over HTTP (token from `$FREEVPN_TOKEN` or `--token-file`) |
| `us-proxy doctor [--json] [--offline] [--strict]` | Check host binaries, helper, proxy, firewall, DNS, HTTPS, and clock skew |
| `us-proxy leaktest [-c CC] [--proxy URL] [--json] [--strict]` | Run IPv4, IPv6, DNS, and WebRTC leak checks |
| `us-proxy metrics [--format prometheus\|json]` | Print process metrics in Prometheus text or JSON format |
| `us-proxy reputation list\|show\|forget [--json]` | Inspect or clear persisted per-relay reputation scores |
| `us-proxy cache status\|clear [--json]` | Inspect or clear provider disk caches and circuit breakers |
| `us-proxy config path\|init\|show\|get\|set\|unset\|edit` | Inspect and edit layered TOML configuration |
| `us-proxy profile list\|show\|create\|delete\|use` | Manage named configuration profiles |
| `us-proxy completion bash\|zsh\|fish [--prog NAME]` | Generate shell completion scripts dynamically |

## Architecture & extension points

New CLI commands drop into `us_proxy/commands/` (auto-registered via `register(subparsers)`), and new gateway API endpoints drop into `us_proxy/web_routes/` (auto-registered via `GET_ROUTES` / `POST_ROUTES`), keeping `cli.py` and `web_app.py` decoupled from feature modules.

State locations:
- `~/.config/us-proxy/config.toml`: user configuration and profiles
- `~/.us-proxy/proxy.state`, `reputation.json`, `cache/`: local proxy state, relay reputation, and conditional provider caches
- `~/.us-proxy/openvpn/`: tunnel profile, PID, log, `sessions.json`, and `favorites.json`
- `~/.us-proxy/tor/` and `~/.us-proxy/share/`: Tor data dir and shared `.ovpn` files
- `/data` (inside Docker): persistent WireGuard keys/peers, Quick Tunnel key, session history, usage, schedule, and favorites

## Security and privacy

- **TLS stays end-to-end.** The forward proxy opens raw `CONNECT` tunnels without TLS interception.
- **Public proxies and volunteer relays are untrusted.** Do not send unencrypted credentials over `pool` or volunteer VPNGate relays, and do not treat free public relays as strong anonymity.
- **Hardened root execution.** On macOS, OpenVPN runs through `us-proxy-helper` (`v5`) with strict config sanitization and path/symlink validation, guarded by the `pf` outbound kill switch. On Linux, WireGuard `.conf` endpoint overrides are validated against injection and remote CLI exports use mode `0600`.
- **Local-only by default.** `us-proxy start` binds `127.0.0.1`. If binding `0.0.0.0`, pair it with `--auth USER:PASS` (`US_PROXY_AUTH`, or `--auth-file` to keep the secret out of `ps`); non-loopback clients cannot reach loopback, link-local or (without `--allow-lan-destinations`) private destinations through the proxy. The gateway generates a bearer token on first start when `FREEVPN_TOKEN` is unset and never accepts it in URLs; every response carries a strict `Content-Security-Policy`, `frame-ancestors 'self'` / `X-Frame-Options: SAMEORIGIN` (the install page frames the Apple profile same-origin) and `nosniff`. A paired phone can rotate the token or forget the gateway from Settings → Gateway access.
- **One OpenVPN sanitizer.** Every path that hands a provider profile to OpenVPN (macOS launcher, root helper, Linux gateway, `vpngate export`/`share`) runs it through `us_proxy/ovpn_sanitize.py`, which drops script, plugin, file and `--`-prefixed directives, lines over 240 UTF-8 bytes and non-ASCII directive lines, and OpenVPN is always launched with `--script-security 1` placed after `--config` (OpenVPN's last option wins). Relay `ip`/`hostname` metadata must be an IP literal or a plain DNS name before it is written into a profile. Relay lists are fetched over HTTPS; the plaintext VPNGate mirror is opt-in (`US_PROXY_VPNGATE_ALLOW_HTTP=1`).
- **No accounts, no telemetry.** Traffic goes only to the free relay/geo endpoints required for operation.

## Development

```bash
make test          # Python test suite (900+ hermetic pytest tests)
make test-go       # Apple Network Relay (relay/) vet + tests, needs Go 1.24+
make test-swift    # macOS Swift package build & XCTest suite (100 tests)
make smoke         # Gateway HTTP smoke test (/healthz, /sw.js, /metrics, /api/*)
make build-app     # Build macos/build/FreeVPN.app
make wheel         # Build a Python wheel via pyproject.toml
```

All Python and Swift test suites are hermetic: network calls are mocked and host firewall/DNS/proxy settings are never modified. CI runs automatically via [.github/workflows/ci.yml](.github/workflows/ci.yml).
